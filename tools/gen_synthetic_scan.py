#!/usr/bin/env python3
"""Writes a synthetic Nessus scan (`.nessus` v2 XML or the matching CSV).

For tests and benchmarks only. Everything is invented: host names are
`host-NNNN.example.test`, addresses come from the three documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), advisories are in the
`CVE-2099` range, and there are no user names, paths or internal names. The
output is byte-identical for one seed: it uses its own small random number
generator (no `random` module), no clock, no network, and only the standard
library.

Size is chosen with `--hosts` and `--findings-per-host`. The second counts the
vulnerability report items per host; each host also gets a few informational
items (Nessus Scan Information, OS identification, CPE) that ingest skips or
reads for context.

Limit: only 762 documentation addresses exist. Hosts beyond the 762nd reuse
addresses (the `host-ip` tag repeats, the host name stays unique), and only
the first 762 hosts can be IP-only (every 20th, named by its address);
after that every host has a name.

Usage:
    gen_synthetic_scan.py --hosts 50 --findings-per-host 30 --seed 7 \
        --format nessus out.nessus
"""

import argparse
import csv
import dataclasses
import io
import pathlib
import sys
from collections.abc import Iterator, Sequence
from typing import IO

# Writes XML, never parses it.
from xml.sax.saxutils import escape, quoteattr  # nosec B406

_MASK = (1 << 64) - 1
_RANGES = ("192.0.2", "198.51.100", "203.0.113")
_ADDRESSES = 254 * len(_RANGES)
_CVE_POOL = 200  # CVE-2099-10001 to CVE-2099-10200, so advisories repeat.
_IP_ONLY_EVERY = 20  # Every 20th host is named by its address only.
_RPM_PLUGIN_BASE = 900100
_OTHER_PLUGIN_BASE = 900500
_RISK = {0: "None", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
_CSV_HEADER = (
    "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,"
    "Synopsis,Description,Solution,See Also,Plugin Output,"
    "CVSS v3.0 Base Score"
).split(",")


class _Rng:
    """SplitMix64: a tiny generator that gives the same numbers everywhere."""

    def __init__(self, seed: int) -> None:
        self._state = seed & _MASK

    def _next(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & _MASK
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK
        return z ^ (z >> 31)

    def below(self, limit: int) -> int:
        """Returns an integer from 0 up to, not including, `limit`."""
        return self._next() % limit

    def chance(self, numerator: int, denominator: int) -> bool:
        """Returns True `numerator` times in `denominator`, on average."""
        return self.below(denominator) < numerator

    def pick[T](self, items: Sequence[T]) -> T:
        """Returns one of `items`."""
        return items[self.below(len(items))]


@dataclasses.dataclass(frozen=True)
class _Release:
    """One OS release a host can run."""

    family: str  # The OS name as Nessus prints it.
    plugin_family: str
    major: int
    minor: int

    @property
    def tag(self) -> str:
        """The release tag in package releases, such as `el8_9`."""
        return f"el{self.major}_{self.minor}"

    def os_string(self, rng: _Rng) -> str:
        """Returns an `operating-system` tag value, in one of three shapes."""
        kernel = {8: "4.18.0", 9: "5.14.0"}[self.major]
        shape = rng.below(3)
        if shape == 0:  # No minor release.
            return f"{self.family} release {self.major}"
        if shape == 1:
            return f"{self.family} release {self.major}.{self.minor}"
        return (
            f"Linux Kernel {kernel} on {self.family} release "
            f"{self.major}.{self.minor}"
        )


_RELEASES = (
    _Release("Red Hat Enterprise Linux", "Red Hat Local Security Checks", 8, 8),
    _Release("Red Hat Enterprise Linux", "Red Hat Local Security Checks", 9, 4),
    _Release("Rocky Linux", "Rocky Linux Local Security Checks", 8, 9),
    _Release("Rocky Linux", "Rocky Linux Local Security Checks", 9, 4),
    _Release("AlmaLinux", "AlmaLinux Local Security Checks", 8, 9),
    _Release("AlmaLinux", "AlmaLinux Local Security Checks", 9, 3),
)
# (name, el8 version, el9 version, epoch prefix). The kernel is handled apart.
_PACKAGES = (
    ("openssl", "1.1.1k", "3.0.7", "1:"),
    ("glibc", "2.28", "2.34", ""),
    ("bash", "4.4.20", "5.1.8", ""),
    ("curl", "7.61.1", "7.76.1", ""),
    ("systemd", "239", "252", ""),
    ("httpd", "2.4.37", "2.4.57", ""),
    ("openssh", "8.0p1", "8.7p1", ""),
    ("sudo", "1.9.5p2", "1.9.5p2", ""),
    ("python3", "3.6.8", "3.9.18", ""),
    ("libxml2", "2.9.7", "2.9.13", ""),
)
_KERNEL = {8: "4.18.0", 9: "5.14.0"}
_NON_RPM = (
    ("Example weak TLS configuration", 443, "www", 2, 5.0),
    ("Example TLS certificate expiry", 8443, "www", 2, 4.3),
    ("Example SSH weak key exchange", 22, "ssh", 2, 5.3),
    ("Example outdated web server banner", 80, "www", 3, 7.5),
)


@dataclasses.dataclass(frozen=True)
class _Item:
    """One `ReportItem`: a row of the CSV or an element of the XML."""

    plugin_id: str
    name: str
    plugin_family: str
    severity: int
    port: int
    service: str
    cves: tuple[str, ...]
    cvss3: str
    cvss2: str
    output: str


@dataclasses.dataclass(frozen=True)
class _Host:
    """One scanned host."""

    name: str
    ip: str
    fqdn: str | None
    os: str | None
    items: tuple[_Item, ...]
    findings: int  # Distinct findings ingest should store for this host.


@dataclasses.dataclass(frozen=True)
class Summary:
    """What a generated file holds.

    Attributes:
        hosts: Hosts written.
        items: Report items written (rows in the CSV).
        findings: Distinct findings ingest should store, by its natural key
            (advisory, package, architecture, kernel slot). It is counted
            here by the rules ingest uses, so a test can compare the two.
        size: Bytes written.
    """

    hosts: int
    items: int
    findings: int
    size: int


def _address(index: int) -> str:
    """Returns the documentation address for host `index` (it wraps)."""
    slot = index % _ADDRESSES
    return f"{_RANGES[slot // 254]}.{slot % 254 + 1}"


def _cves(rng: _Rng) -> tuple[str, ...]:
    """Returns one to three CVEs from a pool small enough to repeat."""
    count = 1 + rng.below(3)
    picked = {10001 + rng.below(_CVE_POOL) for _ in range(count)}
    return tuple(f"CVE-2099-{n}" for n in sorted(picked))


def _scores(rng: _Rng) -> tuple[int, str, str]:
    """Returns severity, CVSS v3 and CVSS v2 (either may be empty)."""
    base = 20 + rng.below(80)  # 2.0 to 9.9
    severity = 4 if base >= 90 else 3 if base >= 70 else 2 if base >= 40 else 1
    v3 = f"{base / 10:.1f}" if not rng.chance(1, 6) else ""
    v2 = f"{max(base - 7, 1) / 10:.1f}" if not rng.chance(1, 4) else ""
    return severity, v3, v2


def _release_pair(
    rng: _Rng, release: _Release, version: str, epoch: str
) -> tuple[str, str]:
    """Returns installed and fixed release strings for a package."""
    build = 1 + rng.below(20)
    tag = release.tag if rng.chance(1, 2) else f"el{release.major}"
    installed = f"{epoch}{version}-{build}.{tag}"
    fixed = f"{epoch}{version}-{build + 1 + rng.below(6)}.{release.tag}"
    return installed, fixed


def _rpm_output(
    rng: _Rng, release: _Release, name: str, version: str, epoch: str
) -> tuple[str, list[str]]:
    """Builds `Remote package installed` text, and the arch per package line."""
    arch = "aarch64" if rng.chance(1, 12) else "x86_64"
    arches = [arch]
    if name == "glibc" and rng.chance(1, 3):
        arches.append("i686")  # A second architecture of one package.
    lines = []
    for each in arches:
        installed, fixed = _release_pair(rng, release, version, epoch)
        lines.append(f"Remote package installed : {name}-{installed}.{each}")
        lines.append(f"Should be                : {name}-{fixed}.{each}")
    return "\n".join(lines) + "\n", arches


def _kernel_output(rng: _Rng, release: _Release) -> str:
    """Builds kernel plugin output: two installed kernels, one running."""
    version = _KERNEL[release.major]
    fixed = f"{version}-{600 + rng.below(40)}.1.{release.tag}"
    installed = [
        f"{version}-{400 + rng.below(100)}.{rng.below(9)}.1.{release.tag}"
        for _ in range(2)
    ]
    lines = []
    for each in installed:
        lines.append(f"Remote package installed : kernel-{each}.x86_64")
        lines.append(f"Should be                : kernel-{fixed}.x86_64")
    lines.append(f"Running kernel : {installed[0]}.x86_64")
    return "\n".join(lines) + "\n"


def _scan_info(credentialed: bool | None) -> _Item | None:
    """Builds the Nessus Scan Information item, or None to leave it out."""
    if credentialed is None:
        return None
    answer = "yes" if credentialed else "no"
    output = (
        "Information about this scan :\n\nNessus version : 10.0.0\n"
        f"Scan type : Normal\nCredentialed checks : {answer}\n"
    )
    return _Item(
        "19506", "Nessus Scan Information", "Settings", 0, 0, "general",
        (), "", "", output,
    )  # fmt: skip


def _cpe_item(release: _Release) -> _Item:
    """Builds the CPE plugin item for a host's release."""
    vendor = {
        "Red Hat Enterprise Linux": "redhat:enterprise_linux",
        "Rocky Linux": "rocky:rocky_linux",
        "AlmaLinux": "almalinux:almalinux",
    }[release.family]
    output = (
        "The remote operating system matched the following CPE :\n\n"
        f"  cpe:/o:{vendor}:{release.major} -> {release.family}\n"
    )
    return _Item(
        "45590", "Common Platform Enumeration (CPE)", "General", 0, 0,
        "general", (), "", "", output,
    )  # fmt: skip


_Key = tuple[str, str, str, str]
"""A finding's natural key within a host: advisory, package key, arch, slot."""


def _vuln_items(
    rng: _Rng, release: _Release, count: int
) -> tuple[list[_Item], set[_Key]]:
    """Builds `count` vulnerability items and the findings they imply.

    About seven in ten are RPM updates (one of them the kernel, with two
    installed kernels); the rest are other plugins on a port. One item in
    eight names no CVE, so ingest gives it a `NESSUS-<plugin>` advisory.
    """
    items: list[_Item] = []
    keys: set[_Key] = set()
    order = list(range(len(_PACKAGES)))
    for i in range(len(order) - 1, 0, -1):  # A seeded shuffle.
        j = rng.below(i + 1)
        order[i], order[j] = order[j], order[i]
    want_rpm = max(1, count * 7 // 10)
    kernel_at = rng.below(want_rpm)
    next_package = 0
    for n in range(count):
        severity, v3, v2 = _scores(rng)
        cves = _cves(rng) if not rng.chance(1, 8) else ()
        is_kernel = n == kernel_at
        is_rpm = is_kernel or (n < want_rpm and next_package < len(order))
        if is_rpm:
            if is_kernel:
                output = _kernel_output(rng, release)
                name, plugin = "kernel", _RPM_PLUGIN_BASE + len(_PACKAGES)
                packages = [
                    ("kernel", "x86_64", slot) for slot in _slot_names(output)
                ]
            else:
                index = order[next_package]
                next_package += 1
                name, v8, v9, epoch = _PACKAGES[index]
                version = v8 if release.major == 8 else v9
                output, arches = _rpm_output(rng, release, name, version, epoch)
                plugin = _RPM_PLUGIN_BASE + index
                packages = [(name, arch, "") for arch in arches]
            title = f"RHSA-2099:{plugin} {name} security update"
            items.append(
                _Item(
                    str(plugin), title, release.plugin_family, severity, 0,
                    "general", cves, v3, v2, output,
                )  # fmt: skip
            )
            for advisory in cves or (f"NESSUS-{plugin}",):
                for pkg_name, arch, slot in packages:
                    keys.add((advisory, pkg_name, arch, slot))
        else:
            title, port, service, base_sev, score = rng.pick(_NON_RPM)
            plugin = _OTHER_PLUGIN_BASE + n
            items.append(
                _Item(
                    str(plugin), f"{title} ({n})", "General", base_sev, port,
                    service, cves, f"{score:.1f}", "", "",
                )  # fmt: skip
            )
            for advisory in cves or (f"NESSUS-{plugin}",):
                keys.add((advisory, str(plugin), "", ""))
    return items, keys


def _slot_names(output: str) -> list[str]:
    """Returns the distinct installed kernel `version-release` values."""
    seen: list[str] = []
    for line in output.splitlines():
        if line.startswith("Remote package installed : kernel-"):
            value = line.split("kernel-", 1)[1].rsplit(".", 1)[0]
            if value not in seen:
                seen.append(value)
    return seen


def _host(rng: _Rng, index: int, findings_per_host: int) -> _Host:
    """Builds host number `index` (from 1)."""
    release = rng.pick(_RELEASES)
    # An IP-only host only while addresses have not wrapped, so its name is
    # never another host's `host-ip`.
    ip_only = index % _IP_ONLY_EVERY == 0 and index <= _ADDRESSES
    ip = _address(index - 1)
    name = ip if ip_only else f"host-{index:04d}.example.test"
    fqdn = None if ip_only else name
    os_text = None if ip_only or rng.chance(1, 15) else release.os_string(rng)
    credentialed: bool | None = not rng.chance(1, 10)
    if rng.chance(1, 25):
        credentialed = None  # No Nessus Scan Information item at all.
    vulns, keys = _vuln_items(rng, release, findings_per_host)
    items: list[_Item] = []
    scan_info = _scan_info(credentialed)
    if scan_info is not None:
        items.append(scan_info)
    items.append(_cpe_item(release))
    info_count = 1 + rng.below(3)
    for n in range(info_count):  # Informational, no CVE: ingest skips them.
        items.append(
            _Item(
                str(900800 + n), f"Example informational item {n}", "General",
                0, 0, "general", (), "", "", "",
            )  # fmt: skip
        )
    if rng.chance(1, 3):  # Informational but carrying a CVE: kept.
        cve = f"CVE-2099-{10001 + rng.below(_CVE_POOL)}"
        items.append(
            _Item(
                "900810", "Example informational item with a CVE", "General",
                0, 0, "general", (cve,), "", "", "",
            )  # fmt: skip
        )
        keys.add((cve, "900810", "", ""))
    items.extend(vulns)
    return _Host(name, ip, fqdn, os_text, tuple(items), len(keys))


_PARAGRAPHS = (
    "The remote host is missing one or more updates that fix security "
    "problems in the component named above. A local attacker, or in some "
    "cases a remote one who can reach the service, may be able to read data "
    "they should not see, crash the service, or run code with the rights of "
    "the affected process. This text is synthetic filler of a realistic "
    "length; it describes no real vulnerability.",
    "Nessus checked the installed package version against the list of "
    "fixed versions published by the distribution. Where the installed "
    "release is older than the fixed release the check reports the item, and "
    "it prints both so that the finding can be compared with the vendor "
    "advisory. Backported fixes are tracked by the release number, not by "
    "the upstream version.",
    "Apply the update with the package manager, restart any service that "
    "uses the component, and reboot if the kernel changed. Where an update "
    "cannot be applied at once, limit access to the service and record a "
    "compensating control. Synthetic text, written to give each report item "
    "a realistic size for speed and memory measurements.",
)


def _text_for(item: _Item) -> tuple[str, str, str]:
    """Returns synthetic synopsis, description and solution for an item."""
    index = int(item.plugin_id) % len(_PARAGRAPHS)
    synopsis = f"The remote host is affected by an issue: {item.name}."
    description = _PARAGRAPHS[index] + "\n\n" + _PARAGRAPHS[(index + 1) % 3]
    return synopsis, description, _PARAGRAPHS[2]


def _xml_item(item: _Item) -> str:
    """Renders one `ReportItem` element."""
    parts = [
        f'<ReportItem port="{item.port}" svc_name={quoteattr(item.service)}'
        f' protocol="tcp" severity="{item.severity}"'
        f' pluginID="{item.plugin_id}" pluginName={quoteattr(item.name)}'
        f" pluginFamily={quoteattr(item.plugin_family)}>"
    ]
    parts += [f"<cve>{cve}</cve>" for cve in item.cves]
    if item.cvss2:
        parts.append(f"<cvss_base_score>{item.cvss2}</cvss_base_score>")
    if item.cvss3:
        parts.append(f"<cvss3_base_score>{item.cvss3}</cvss3_base_score>")
    if item.severity > 0:  # Informational items carry no descriptive text.
        synopsis, description, solution = _text_for(item)
        parts.append(f"<synopsis>{escape(synopsis)}</synopsis>")
        parts.append(f"<description>{escape(description)}</description>")
        parts.append(f"<solution>{escape(solution)}</solution>")
        parts.append(f"<risk_factor>{_RISK[item.severity]}</risk_factor>")
    if item.output:
        parts.append(f"<plugin_output>{escape(item.output)}</plugin_output>")
    parts.append("</ReportItem>")
    return "\n".join(parts) + "\n"


def _xml_host(host: _Host) -> str:
    """Renders one `ReportHost` element."""
    tags = [f'<tag name="host-ip">{host.ip}</tag>']
    if host.fqdn:
        tags.append(f'<tag name="host-fqdn">{host.fqdn}</tag>')
        short = host.fqdn.split(".")[0]
        tags.append(f'<tag name="hostname">{short}</tag>')
    if host.os:
        tags.append(f'<tag name="operating-system">{escape(host.os)}</tag>')
    head = (
        f"<ReportHost name={quoteattr(host.name)}>\n<HostProperties>\n"
        + "\n".join(tags)
        + "\n</HostProperties>\n"
    )
    return head + "".join(_xml_item(i) for i in host.items) + "</ReportHost>\n"


def _csv_rows(host: _Host) -> Iterator[list[str]]:
    """Yields the CSV rows of one host, one per report item."""
    for item in host.items:
        synopsis, description, solution = (
            _text_for(item) if item.severity > 0 else ("", "", "")
        )
        yield [
            item.plugin_id,
            ", ".join(item.cves),
            item.cvss2,
            _RISK[item.severity],
            host.name,
            "tcp",
            str(item.port),
            item.name,
            synopsis,
            description,
            solution,
            "",
            item.output,
            item.cvss3,
        ]


def generate(
    stream: IO[str],
    *,
    hosts: int,
    findings_per_host: int,
    seed: int,
    output_format: str,
) -> Summary:
    """Writes a synthetic scan to `stream`.

    Args:
        stream: A text stream opened with UTF-8 and `newline=""`.
        hosts: How many hosts to write (at least 1).
        findings_per_host: Vulnerability report items per host (at least 1).
        seed: The random seed. One seed gives one file, byte for byte.
        output_format: `nessus` or `csv`.

    Returns:
        What was written, and how many findings ingest should store.

    Raises:
        ValueError: A size is below 1, or the format is not known.
    """
    if hosts < 1 or findings_per_host < 1:
        raise ValueError("--hosts and --findings-per-host must be at least 1")
    if output_format not in ("nessus", "csv"):
        raise ValueError("--format must be nessus or csv")
    rng = _Rng(seed)
    written = 0
    items = 0
    findings = 0

    def put(text: str) -> None:
        nonlocal written
        stream.write(text)
        written += len(text.encode("utf-8"))

    sink = io.StringIO(newline="")
    writer = csv.writer(sink, lineterminator="\n")
    if output_format == "nessus":
        put('<?xml version="1.0" ?>\n<NessusClientData_v2>\n<Policy>\n')
        put("<policyName>Synthetic Credentialed Linux Audit</policyName>\n")
        put('</Policy>\n<Report name="synthetic scan">\n')
    else:
        writer.writerow(_CSV_HEADER)
        put(sink.getvalue())
        sink.seek(0)
        sink.truncate()
    for index in range(1, hosts + 1):
        host = _host(rng, index, findings_per_host)
        items += len(host.items)
        findings += host.findings
        if output_format == "nessus":
            put(_xml_host(host))
        else:
            writer.writerows(_csv_rows(host))
            put(sink.getvalue())
            sink.seek(0)
            sink.truncate()
    if output_format == "nessus":
        put("</Report>\n</NessusClientData_v2>\n")
    return Summary(hosts, items, findings, written)


def main(argv: Sequence[str] | None = None) -> int:
    """Runs the command line.

    Args:
        argv: Arguments, or None for `sys.argv`.

    Returns:
        The exit status: 0 on success, 2 on a bad argument.
    """
    parser = argparse.ArgumentParser(
        description=__doc__.split("\n\n", maxsplit=1)[0]
    )
    parser.add_argument("output", type=pathlib.Path, help="File to write.")
    parser.add_argument("--hosts", type=int, default=10)
    parser.add_argument("--findings-per-host", type=int, default=20)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--format", choices=("nessus", "csv"), default="nessus")
    args = parser.parse_args(argv)
    try:
        with args.output.open("w", encoding="utf-8", newline="") as stream:
            summary = generate(
                stream,
                hosts=args.hosts,
                findings_per_host=args.findings_per_host,
                seed=args.seed,
                output_format=args.format,
            )
    except ValueError as error:
        parser.error(str(error))
    print(
        f"{args.output}: {summary.hosts} hosts, {summary.items} items, "
        f"{summary.findings} findings expected, {summary.size} bytes",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
