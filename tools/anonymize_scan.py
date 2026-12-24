#!/usr/bin/env python3
"""Turns a scanner export into a candidate test fixture.

A HELPER, NOT A GUARANTEE. It replaces what it can recognise, and a person
reviews every line of the output before it is committed (engineering
standards, section 9). It cannot know every way a name or a secret appears
in free text.

What it replaces, consistently (one value gets one stand-in everywhere in a
run, so relationships survive):

* Host names and addresses read from the export's own host fields: the
  Nessus `ReportHost` name and its `host-fqdn`, `host-rdns`, `hostname`,
  `netbios-name` and `host-ip` tags, or a CSV's host, name and address
  columns. A full name becomes `host-NNN.example.test`, its first label
  `host-NNN`.
* Every other IPv4 address, into the documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24), and every IPv6 address into
  `2001:db8::/32`. Loopback, unspecified, netmask-like and documentation
  addresses are kept. A four-part version on its own (`Version : 1.0.2.11`)
  looks like an address and is replaced too; one joined to a package name
  by `-` or `+` is kept. Check versions in the output.
* MAC addresses, also in the Cisco form `001a.2b3c.4d5e`, into the
  documentation MAC range `00:00:5e:00:53:NN`.
* E-mail addresses, `DOMAIN\\user` names in any case (in JSON text, where a
  backslash is written twice, `DOMAIN\\\\user`) and `user`, `username`,
  `login`, `account` and `owner` values (`owner=pat`, `Login : pat`).
* `password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `api key` and
  `community` values, also when the key is quoted (`"password": "x"`), and an
  `Authorization` value or a `Bearer` value of any length, which become
  `[REDACTED]`.
* Absolute file paths (two segments or more, or a Windows drive path).
* Names under an internal suffix such as `.corp`, `.local` or `.internal`.

Stand-ins are numbered in order of first appearance. Nothing derived from an
original value is written, and the mapping is never saved.

The report on standard error gives counts per category, then warnings with
line numbers only (never the value) for what it could not classify: names
under an unknown suffix, a name that shares a label with the domain of a
host in the export (a company name under a public suffix, such as
`mail.acme.com.au`), long key-like strings, host names too short to replace
safely, and running out of stand-ins.

The tool needs Python 3.10 or later. Run it through uv, so the project's own
interpreter is used:

    uv run python tools/anonymize_scan.py export.nessus new.nessus
"""

import argparse
import bisect
import collections
import csv
import dataclasses
import io
import ipaddress
import pathlib
import re
import sys
from collections.abc import Callable, Iterator, Sequence

MAX_BYTES = 256 * 1024 * 1024
MIN_SHORT_NAME = 3  # A shorter host label is too likely to be a real word.
_DOC_RANGES = ("192.0.2", "198.51.100", "203.0.113")
_DOC_NETWORKS = tuple(
    ipaddress.ip_network(f"{prefix}.0/24") for prefix in _DOC_RANGES
) + (ipaddress.ip_network("2001:db8::/32"),)
_MAX_MACS = 256
_REDACTED = "[REDACTED]"
_HOST_TAGS = ("host-fqdn", "host-rdns", "hostname", "netbios-name", "host-ip")
_HOST_COLUMNS = frozenset(
    {
        "host",
        "hostname",
        "host name",
        "fqdn",
        "dns name",
        "netbios",
        "netbios name",
        "ip",
        "ip address",
        "ipv4",
        "ipv6",
        "devicename",
        "device name",
        "computer name",
        "asset name",
    }
)
_INTERNAL_SUFFIXES = (
    "corp",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "intra",
    "lan",
    "home",
    "private",
    "ad",
)
_PUBLIC_SUFFIXES = frozenset(
    {
        "com",
        "net",
        "org",
        "edu",
        "gov",
        "mil",
        "int",
        "io",
        "co",
        "uk",
        "au",
        "de",
        "fr",
        "jp",
        "ca",
        "nz",
        "us",
        "eu",
        "info",
        "biz",
        "test",
        "example",
        "invalid",
        "localhost",
    }
)

_REPORT_HOST = re.compile(r'<ReportHost\s+name="([^"]*)"')
_TAG = re.compile(
    r'<tag\s+name="(' + "|".join(_HOST_TAGS) + r')">([^<]*)</tag>'
)
# The key may be quoted (`"password": "x"`): the quote after the key and the
# one before the value stay, and only the value is replaced.
_CREDENTIAL = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|secret|token|api[ _-]?key|community)"
    r"([\"']?\s*[:=]\s*[\"']?)([^\s,;\"'<]+)"
)
# `Authorization: Bearer <value>`: the scheme stays and whatever follows goes,
# however short. A bare `Bearer <value>` of 8 or more characters goes too.
_AUTHORIZATION = re.compile(
    r"(?i)\b(authorization[\"']?\s*[:=]\s*[\"']?"
    r"(?:(?:bearer|basic|digest|negotiate|ntlm|token)\s+)?)"
    r"([^\s,;\"'<]+)"
)
_BEARER = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=-]{8,})")
_WINDOWS_PATH = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|]*")
_UNIX_PATH = re.compile(
    r"(?<![\w/:.<>~@-])/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._@+-]*)+"
)
_EMAIL = re.compile(r"\b[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b")
# A domain may be written in any case (`acme\jdoe`).
_DOMAIN_USER = re.compile(r"\b[A-Za-z][A-Za-z0-9-]{1,14}\\([A-Za-z0-9._$-]+)")
# In JSON a literal backslash is written `\\` (`acme\\jdoe`). A one-backslash
# escape such as `\n` can never match two, so no case needs excluding.
_DOMAIN_USER_JSON = re.compile(
    r"\b[A-Za-z][A-Za-z0-9-]{1,14}\\\\([A-Za-z0-9._$-]+)"
)
_USER_FIELD = re.compile(
    r"(?i)\b(user(?:[ _-]?name)?|login|account|owner)(\s*[:=]\s*)([^\s,;\"'<]+)"
)
_INTERNAL_NAME = re.compile(
    r"(?i)(?<![\w.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:"
    + "|".join(_INTERNAL_SUFFIXES)
    + r")(?![\w.-])"
)
_MAC = re.compile(
    r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])"
)
# `001a.2b3c.4d5e`: three groups of four hex digits, as Cisco writes a MAC.
_MAC_CISCO = re.compile(
    r"(?<![\w.:-])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.:-])"
)
_DOTTED_ANY = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?![\w.-])")
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?![\w:])")
# Not after `-` or `+`, so a version such as `openssl-1.0.2.11` is kept.
_IPV4 = re.compile(r"(?<![\w.+-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]|-\d)")
_DOTTED_NAME = re.compile(
    r"(?i)(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+){2,}\.([a-z]{2,})(?![\w.-])"
)
_KEY_LIKE = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{32,}={0,2}(?![\w+/=-])")
_HEX = re.compile(r"[0-9a-fA-F]+")
_STAND_IN = re.compile(r"host-[0-9]+")


class InputError(Exception):
    """The input cannot be anonymized (too big, not UTF-8, or no output)."""


@dataclasses.dataclass
class Report:
    """What one run replaced, and what it could not classify.

    Attributes:
        replaced: Count per category of the values replaced (each
            occurrence).
        warnings: (line number, message) pairs. A message never holds the
            value it is about.
    """

    replaced: collections.Counter[str] = dataclasses.field(
        default_factory=collections.Counter
    )
    warnings: list[tuple[int, str]] = dataclasses.field(default_factory=list)

    def lines(self) -> Iterator[str]:
        """The report as text.

        Yields:
            One line per category, then one per warning, then the
            reminder that a person reviews the output.
        """
        yield "Replaced:"
        for category, count in sorted(self.replaced.items()):
            yield f"  {category}: {count}"
        if not self.replaced:
            yield "  nothing"
        yield f"Warnings: {len(self.warnings)}"
        for line, message in sorted(set(self.warnings)):
            where = f"line {line}" if line else "host fields"
            yield f"  {where}: {message}"
        yield (
            "This is a helper, not a guarantee: review every line of the"
            " output before it is committed."
        )


class _Stand:
    """Numbers each distinct value in order of first appearance."""

    def __init__(self, make: Callable[[int], str | None]) -> None:
        self._make = make
        self._seen: dict[str, str | None] = {}

    def get(self, key: str) -> str | None:
        if key not in self._seen:
            self._seen[key] = self._make(len(self._seen) + 1)
        return self._seen[key]


def _doc_ipv4(number: int) -> str | None:
    if number > 254 * len(_DOC_RANGES):
        return None
    block, host = divmod(number - 1, 254)
    return f"{_DOC_RANGES[block]}.{host + 1}"


def _doc_mac(number: int) -> str | None:
    if number > _MAX_MACS:
        return None
    return f"00:00:5e:00:53:{number - 1:02x}"


def _is_documentation(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    return any(address in network for network in _DOC_NETWORKS)


def _keeps(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for an address that names no host: kept as it is."""
    if _is_documentation(address):
        return True
    if address.is_loopback or address.is_unspecified:
        return True
    if isinstance(address, ipaddress.IPv4Address):
        # A netmask or broadcast-like value, such as 255.255.255.0.
        return str(address).startswith("255.")
    return False


class _Lines:
    """Finds the line number of an offset in one text."""

    def __init__(self, text: str) -> None:
        self._starts = [0] + [
            i + 1 for i, char in enumerate(text) if char == "\n"
        ]

    def of(self, index: int) -> int:
        return bisect.bisect_right(self._starts, index)


class Anonymizer:
    """Replaces identifying values in one export's text."""

    def __init__(self) -> None:
        self.report = Report()
        self._hosts = _Stand(lambda n: f"host-{n:03d}")
        self._ipv4 = _Stand(_doc_ipv4)
        self._ipv6 = _Stand(lambda n: f"2001:db8::{n:x}")
        self._macs = _Stand(_doc_mac)
        self._users = _Stand(lambda n: f"user-{n:03d}")
        self._paths = _Stand(lambda n: f"path-{n:03d}")
        self._names = _Stand(lambda n: f"name-{n:03d}.example.test")
        self._full: dict[str, str] = {}
        self._short: dict[str, str] = {}
        # Labels of the hosts' domains (`acme` of `web1.acme.com.au`), to
        # warn about the same name elsewhere in the text.
        self._org_labels: set[str] = set()
        self._json = False

    def anonymize(self, text: str) -> str:
        """Returns the text with every value it recognises replaced.

        Args:
            text: The whole export, as text.

        Returns:
            The anonymized text. `report` holds what was done.
        """
        self._seed(text)
        # In JSON a backslash is written `\\`, so DOMAIN\user is read in its
        # escaped form there, and `line1\nline2` is never taken for one.
        self._json = text.lstrip()[:1] in ("{", "[")
        steps: tuple[
            tuple[re.Pattern[str], Callable[[re.Match[str]], str]], ...
        ] = (
            (_CREDENTIAL, self._credential),
            (_AUTHORIZATION, self._authorization),
            (_BEARER, self._authorization),
            (_WINDOWS_PATH, self._path),
            (_UNIX_PATH, self._path),
            (_EMAIL, self._email),
            (
                _DOMAIN_USER_JSON if self._json else _DOMAIN_USER,
                self._domain_user_json if self._json else self._domain_user,
            ),
            (_USER_FIELD, self._user_field),
        )
        for pattern, replace in steps:
            text = pattern.sub(replace, text)
        text = self._replace_hosts(text)
        lined: tuple[
            tuple[re.Pattern[str], Callable[[re.Match[str], int], str]], ...
        ] = (
            (_INTERNAL_NAME, self._internal_name),
            (_MAC, self._mac),
            (_MAC_CISCO, self._mac),
            (_IPV6_CANDIDATE, self._ipv6_address),
            (_IPV4, self._ipv4_address),
        )
        for pattern, with_line in lined:
            text = self._sub_with_lines(pattern, with_line, text)
        self._warn_unclassified(text)
        return text

    # --- hosts -----------------------------------------------------------

    def _seed(self, text: str) -> None:
        """Reads host names from the export's own host fields."""
        values: list[str] = []
        if text.lstrip().startswith("<"):
            values += _REPORT_HOST.findall(text)
            values += [value for _, value in _TAG.findall(text)]
        else:
            values += _csv_host_values(text)
        for value in values:
            self._add_host(value.strip())

    def _add_host(self, value: str) -> None:
        if not value or _address(value) is not None:
            return  # An address is replaced by the address steps.
        name = value.lower().rstrip(".")
        first = name.split(".", 1)[0]
        if name.endswith(".example.test") or _STAND_IN.fullmatch(first):
            return  # Already a stand-in: keep it, so a clean file is kept.
        stand = self._hosts.get(first)
        assert stand is not None
        if "." in name:
            self._full.setdefault(name, f"{stand}.example.test")
            self._org_labels.update(
                part
                for label in name.split(".")[1:]
                if label not in _PUBLIC_SUFFIXES
                for part in _label_words(label)
            )
        if len(first) >= MIN_SHORT_NAME:
            self._short.setdefault(first, stand)
        else:
            self.report.warnings.append(
                (0, "a host name is too short to replace in free text")
            )

    def _replace_hosts(self, text: str) -> str:
        for table in (self._full, self._short):
            if table:
                text = self._replace_names(text, table)
        return text

    def _replace_names(self, text: str, table: dict[str, str]) -> str:
        """Replaces each name in `table`, longest first, ignoring case."""
        names = sorted(table, key=len, reverse=True)
        pattern = re.compile(
            r"(?i)(?<![\w.-])(?:"
            + "|".join(re.escape(n) for n in names)
            + r")(?![\w-]|\.[\w-])"
        )

        def swap(match: re.Match[str]) -> str:
            self.report.replaced["host names"] += 1
            return table[match.group(0).lower()]

        return pattern.sub(swap, text)

    # --- one pattern each ------------------------------------------------

    def _credential(self, match: re.Match[str]) -> str:
        self.report.replaced["credentials"] += 1
        return f"{match.group(1)}{match.group(2)}{_REDACTED}"

    def _authorization(self, match: re.Match[str]) -> str:
        if match.group(2) == _REDACTED:
            return match.group(0)
        self.report.replaced["credentials"] += 1
        return f"{match.group(1)}{_REDACTED}"

    def _path(self, match: re.Match[str]) -> str:
        self.report.replaced["file paths"] += 1
        value = match.group(0)
        stand = self._paths.get(value)
        return f"C:\\{stand}" if "\\" in value else f"/{stand}"

    def _email(self, match: re.Match[str]) -> str:
        self.report.replaced["e-mail addresses"] += 1
        # Keyed by the local part, so `jsmith@...` and `ACME\\jsmith` agree.
        local = match.group(0).split("@", 1)[0].lower()
        return f"{self._users.get(local)}@example.test"

    def _domain_user(self, match: re.Match[str]) -> str:
        self.report.replaced["user names"] += 1
        return f"EXAMPLE\\{self._users.get(match.group(1).lower())}"

    def _domain_user_json(self, match: re.Match[str]) -> str:
        self.report.replaced["user names"] += 1
        user = self._users.get(match.group(1).lower())
        return f"EXAMPLE\\\\{user}"

    def _user_field(self, match: re.Match[str]) -> str:
        if match.group(3) == _REDACTED:
            return match.group(0)
        self.report.replaced["user names"] += 1
        user = self._users.get(match.group(3).lower())
        return f"{match.group(1)}{match.group(2)}{user}"

    def _sub_with_lines(
        self,
        pattern: re.Pattern[str],
        replace: Callable[[re.Match[str], int], str],
        text: str,
    ) -> str:
        lines = _Lines(text)
        return pattern.sub(lambda m: replace(m, lines.of(m.start())), text)

    def _internal_name(self, match: re.Match[str], _: int) -> str:
        if match.group(0).lower().endswith(".example.test"):
            return match.group(0)
        self.report.replaced["internal names"] += 1
        stand = self._names.get(match.group(0).lower())
        assert stand is not None
        return stand

    def _mac(self, match: re.Match[str], line: int) -> str:
        # Keyed by the twelve hex digits, so the colon, dash and Cisco forms
        # of one MAC get one stand-in.
        value = re.sub(r"[^0-9a-f]", "", match.group(0).lower())
        if value.startswith("00005e0053"):
            return match.group(0)
        stand = self._macs.get(value)
        if stand is None:
            self.report.warnings.append((line, "out of documentation MACs"))
            return "00:00:5e:00:53:ff"
        self.report.replaced["MAC addresses"] += 1
        return stand

    def _ipv6_address(self, match: re.Match[str], line: int) -> str:
        del line
        value = match.group(0)
        address = _address(value)
        if not isinstance(address, ipaddress.IPv6Address) or _keeps(address):
            return value
        self.report.replaced["IPv6 addresses"] += 1
        stand = self._ipv6.get(str(address))
        assert stand is not None
        return stand

    def _ipv4_address(self, match: re.Match[str], line: int) -> str:
        value = match.group(0)
        address = _address(value)
        if not isinstance(address, ipaddress.IPv4Address) or _keeps(address):
            return value
        stand = self._ipv4.get(str(address))
        if stand is None:
            self.report.warnings.append(
                (line, "out of documentation addresses; 192.0.2.255 used")
            )
            return "192.0.2.255"
        self.report.replaced["IPv4 addresses"] += 1
        return stand

    # --- what is left ----------------------------------------------------

    def _warn_unclassified(self, text: str) -> None:
        lines = _Lines(text)
        for match in _DOTTED_NAME.finditer(text):
            if match.group(1).lower() not in _PUBLIC_SUFFIXES:
                self.report.warnings.append(
                    (lines.of(match.start()), "a name under an unknown suffix")
                )
        for match in _DOTTED_ANY.finditer(text):
            words = {
                word
                for label in match.group(0).lower().split(".")
                for word in _label_words(label)
            }
            if words & self._org_labels:
                self.report.warnings.append(
                    (
                        lines.of(match.start()),
                        "a name that shares a label with a host's domain",
                    )
                )
        for match in _KEY_LIKE.finditer(text):
            if not _HEX.fullmatch(match.group(0)):
                self.report.warnings.append(
                    (lines.of(match.start()), "a long string that may be a key")
                )


def _label_words(label: str) -> list[str]:
    """Splits one domain label into the words that could name a company.

    `acme-corp` gives `acme-corp`, `acme` and (since `corp` is an internal
    suffix and not a name) nothing for that part. Words under
    `MIN_SHORT_NAME` characters and the public and internal suffixes are
    left out.
    """
    return [
        word
        for word in (label, *label.split("-"))
        if len(word) >= MIN_SHORT_NAME
        and word not in _PUBLIC_SUFFIXES
        and word not in _INTERNAL_SUFFIXES
    ]


def _address(
    value: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _csv_host_values(text: str) -> list[str]:
    """Reads the host columns of a CSV export, or nothing if it is not one."""
    try:
        rows = csv.reader(io.StringIO(text.lstrip("\ufeff")))
        header = next(rows, [])
        wanted = [
            i
            for i, name in enumerate(header)
            if name.strip().lower() in _HOST_COLUMNS
        ]
        return [row[i] for row in rows for i in wanted if i < len(row)]
    except csv.Error:
        return []


def anonymize_file(source: pathlib.Path, target: pathlib.Path) -> Report:
    """Anonymizes one export into a new file.

    Args:
        source: The export to read (UTF-8, at most `MAX_BYTES`).
        target: The file to write. It must not exist yet.

    Returns:
        What was replaced and what could not be classified.

    Raises:
        InputError: The source is too big or not UTF-8, or the target
            exists.
    """
    if target.exists() or target.is_symlink():
        raise InputError("the output file exists; choose a new name")
    if source.stat().st_size > MAX_BYTES:
        raise InputError(f"the input is larger than {MAX_BYTES} bytes")
    try:
        text = source.read_bytes().decode("utf-8")
    except UnicodeDecodeError as error:
        raise InputError("the input is not UTF-8 text") from error
    anonymizer = Anonymizer()
    result = anonymizer.anonymize(text)
    with target.open("x", encoding="utf-8", newline="") as stream:
        stream.write(result)
    return anonymizer.report


def main(argv: Sequence[str] | None = None) -> int:
    """Runs the tool.

    Args:
        argv: The arguments, without the program name; None reads
            `sys.argv`.

    Returns:
        0 when the output was written, 1 when it was refused.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Write an anonymized copy of a scanner export, as a candidate"
            " test fixture. A helper, not a guarantee: review every line."
        )
    )
    parser.add_argument("source", type=pathlib.Path, help="the export")
    parser.add_argument(
        "target", type=pathlib.Path, help="the new file (must not exist)"
    )
    args = parser.parse_args(argv)
    try:
        report = anonymize_file(args.source, args.target)
    except (InputError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for line in report.lines():
        print(line, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
