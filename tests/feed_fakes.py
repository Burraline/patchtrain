"""A deterministic fake network for feed tests.

Bytes depend only on the fixtures and the test: gzip is written with
`mtime=0` and tar members with `mtime=0`, so a repeat sync sees identical
content whatever the clock says.
"""

import bz2
import gzip
import hashlib
import io
import json
import pathlib
import tarfile
import zipfile
from compression import zstd

from patchtrain.feeds import debian_cve_list
from patchtrain.feeds import debian_osv
from patchtrain.feeds import errors
from patchtrain.feeds import redhat_archive
from patchtrain.feeds import redhat_csaf
from patchtrain.feeds import ubuntu_vex

FEEDS = pathlib.Path(__file__).parent / "fixtures" / "feeds"
VEX_CVE = "CVE-2099-0001"
ARCHIVE_NAME = "csaf_vex_2099-01-01.tar.zst"
ARCHIVE_URL = redhat_archive.archive_url(ARCHIVE_NAME)


def _read(name):
    return (FEEDS / name).read_bytes()


def vex_for(cve_id):
    """The sample VEX file, rewritten to describe `cve_id`."""
    return _read("redhat_vex_sample.json").replace(
        VEX_CVE.encode(), cve_id.encode()
    )


def member_name(cve_id):
    """The archive path of a CVE's file: `<year>/cve-<year>-<n>.json`."""
    return f"{cve_id[4:8]}/{cve_id.lower()}.json"


def build_archive(members):
    """Builds a `.tar.zst` from `(name, content_or_TarInfo kwargs)` pairs.

    Each item is `(name, bytes)` for a regular file, or
    `(name, bytes, type, linkname)` for another kind of member. Nothing
    depends on the clock: mtime, owner, and mode are fixed.
    """
    buffer = io.BytesIO()
    with tarfile.open(
        fileobj=buffer, mode="w", format=tarfile.GNU_FORMAT
    ) as archive:
        for name, content, *rest in members:
            info = tarfile.TarInfo(name)
            info.mtime = 0
            info.mode = 0o644
            info.size = len(content)
            if rest:
                info.type, info.linkname = rest
                info.size = 0 if info.type != tarfile.REGTYPE else info.size
            archive.addfile(info, io.BytesIO(content) if info.size else None)
    return zstd.compress(buffer.getvalue())


def archive_for(cve_ids):
    """A good archive holding the sample VEX file for each CVE."""
    return build_archive(
        [(member_name(cve), vex_for(cve)) for cve in sorted(cve_ids)]
    )


_AMAZON_BASE = "https://cdn.amazonlinux.com/fake/core/" + "d" * 64
_AMAZON_SHORT = {"/2/": "amazon-linux-2", "/al2023/": "amazon-linux-2023"}


def amazon_updateinfo(short, release="1", cve="CVE-2099-0001", arch="x86_64"):
    """A one-advisory `updateinfo.xml.gz` for the named release.

    Args:
        short: `amazon-linux-2` or `amazon-linux-2023`.
        release: The fixed build's release for package `openssl` version 1.0.
        cve: The CVE the advisory fixes.
        arch: The fixed build's architecture.

    Returns:
        The gzip bytes.
    """
    prefix = "ALAS2023" if short.endswith("2023") else "ALAS2"
    xml = (
        '<?xml version="1.0" ?><updates><update type="security">'
        f"<id>{prefix}-2099-1</id><severity>important</severity>"
        '<issued date="2099-01-01 00:00:00"/><references><reference'
        f' id="{cve}" type="cve"/></references><pkglist>'
        f'<collection short="{short}"><package name="openssl"'
        f' version="1.0" release="{release}" epoch="0" arch="{arch}"/>'
        "</collection></pkglist></update></updates>"
    )
    return gzip.compress(xml.encode(), mtime=0)


def amazon_response(url, data=None):
    """The default answer for an Amazon Linux URL, or None.

    Args:
        url: The request.
        data: Release short name to the `updateinfo.xml.gz` bytes to serve
            instead of the default one.

    Returns:
        The bytes, or None when the URL is not Amazon's.
    """
    if "cdn.amazonlinux.com" not in url:
        return None
    short = next(v for k, v in _AMAZON_SHORT.items() if k in url)
    if url.endswith("mirror.list"):
        return (
            _AMAZON_BASE
            + ("/2/" if short.endswith("-2") else "/al2023/")
            + "\n"
        ).encode()
    data = (data or {}).get(short) or amazon_updateinfo(short)
    if url.endswith("repomd.xml"):
        digest = hashlib.sha256(data).hexdigest()
        return (
            '<repomd xmlns="http://linux.duke.edu/metadata/repo">'
            f'<data type="updateinfo"><checksum type="sha256">{digest}'
            '</checksum><location href="repodata/updateinfo.xml.gz"/>'
            f"<size>{len(data)}</size></data></repomd>"
        ).encode()
    return data


DEBIAN_URL = "https://security-tracker.debian.org/tracker/data/json"
ALPINE_BASE = "https://secdb.alpinelinux.org"


DEBIAN_LIST_FILLER = debian_cve_list.MIN_ENTRIES
"""CVE headings with no old release added to a fake tracker CVE list, so it
passes the floor a real file must reach."""


def debian_cve_list_file(entries=None, filler=DEBIAN_LIST_FILLER):
    """A tracker `data/CVE/list` in the real form, with synthetic entries.

    Args:
        entries: `{cve: [line, ...]}`, each line without its leading tab,
            such as `"[bullseye] - expat 2.2.10-2+deb11u9"`. The default has
            none.
        filler: How many headings with only a Debian 12 line to add after
            them.

    Returns:
        The plain text's bytes, the same for the same arguments.
    """
    lines = []
    for cve, body in (entries or {}).items():
        lines.append(f"{cve} (synthetic)")
        lines.extend(f"\t{line}" for line in body)
    for n in range(filler):
        lines.append(f"CVE-2099-{100000 + n}")
        lines.append("\t[bookworm] - zz-filler 1.0-1")
    return ("\n".join(lines) + "\n").encode()


DEBIAN_OSV_FILLER = debian_osv.MIN_ADVISORIES
"""DSA records with no old release added to a fake OSV Debian file, so it
passes the floor a real file must reach."""


def debian_osv_zip(advisories=None, filler=DEBIAN_OSV_FILLER):
    """An OSV Debian `all.zip` in the real shape.

    Args:
        advisories: `{id: {"upstream": [cve, ...], "affected": [(ecosystem,
            package, fixed), ...]}}`. The default has one DLA fixing
            `CVE-2099-0011` in `expat` on Debian 11.
        filler: How many DSA records for Debian 12 to add after them.

    Returns:
        The zip's bytes, the same for the same arguments.
    """
    if advisories is None:
        advisories = {
            "DLA-9001-1": {
                "upstream": ["CVE-2099-0011"],
                "affected": [("Debian:11", "expat", "2.2.10-2+deb11u9")],
            }
        }
    found = dict(advisories)
    for n in range(filler):
        found[f"DSA-{90000 + n}-1"] = {
            "upstream": [f"CVE-2099-{10000 + n}"],
            "affected": [("Debian:12", "zz-filler", "1.0-1")],
        }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for osv_id, body in found.items():
            document = {
                "id": osv_id,
                "modified": "2099-01-01T00:00:00Z",
                "upstream": body["upstream"],
                "affected": [
                    {
                        "package": {"ecosystem": eco, "name": name},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": fix}],
                            }
                        ],
                    }
                    for eco, name, fix in body["affected"]
                ],
            }
            info = zipfile.ZipInfo(f"{osv_id}.json", (2099, 1, 1, 0, 0, 0))
            archive.writestr(info, json.dumps(document), zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


_DEBIAN_OSV_DEFAULT = None


def _default_debian_osv():
    """The default fake OSV Debian file, built once per test process."""
    global _DEBIAN_OSV_DEFAULT  # pylint: disable=global-statement
    if _DEBIAN_OSV_DEFAULT is None:
        _DEBIAN_OSV_DEFAULT = debian_osv_zip()
    return _DEBIAN_OSV_DEFAULT


_DEBIAN_LIST_DEFAULT = None


def _default_debian_list():
    """The default fake tracker CVE list, built once per test process."""
    global _DEBIAN_LIST_DEFAULT  # pylint: disable=global-statement
    if _DEBIAN_LIST_DEFAULT is None:
        _DEBIAN_LIST_DEFAULT = debian_cve_list_file()
    return _DEBIAN_LIST_DEFAULT


DEBIAN_FILLER = 1_000
"""Packages with no entries added to a fake tracker file, so it passes the
floor a real file must reach (`debian.MIN_PACKAGES`)."""


def debian_tracker(entries=None, filler=DEBIAN_FILLER):
    """A Debian tracker file in the real shape.

    Args:
        entries: `{package: {cve: {release: statement}}}`; a statement is a
            dict with `status` and optionally `fixed_version` and `urgency`.
            The default has one fixed entry for `expat` on bookworm and one
            `TEMP-` entry, which is not a CVE.
        filler: How many empty packages (`zz-filler-N`, no entries) to add
            after them; 0 for none.

    Returns:
        The JSON bytes (not gzipped).
    """
    if entries is None:
        entries = {
            "expat": {
                "CVE-2099-0001": {
                    "bookworm": {
                        "status": "resolved",
                        "fixed_version": "2.5.0-1+deb12u1",
                    },
                    "trixie": {"status": "resolved", "fixed_version": "0"},
                },
                "TEMP-0000000-ABCDEF": {
                    "bookworm": {"status": "open"},
                },
            }
        }
    data = {
        package: {
            cve: {
                "description": "synthetic",
                "releases": {
                    release: {
                        "repositories": {release: "1.0-1"},
                        "urgency": "not yet assigned",
                        **statement,
                    }
                    for release, statement in releases.items()
                },
            }
            for cve, releases in cves.items()
        }
        for package, cves in entries.items()
    }
    data.update({f"zz-filler-{n}": {} for n in range(filler)})
    return json.dumps(data).encode()


def alpine_file(branch, repository, packages=None):
    """One Alpine SecDB file in the real shape.

    Args:
        branch: `v3.20`.
        repository: `main` or `community`.
        packages: `{name: {version: [cve, ...]}}`. The default fixes
            CVE-2099-0001 in `busybox` at `1.36.1-r1` on `main` only.

    Returns:
        The JSON bytes.
    """
    if packages is None:
        packages = (
            {"busybox": {"1.36.1-r1": ["CVE-2099-0001"]}}
            if repository == "main"
            else {}
        )
    return json.dumps(
        {
            "apkurl": "{{urlprefix}}/{{distroversion}}/{{reponame}}/{{arch}}/"
            "{{pkg.name}}-{{pkg.ver}}.apk",
            "archs": ["x86_64"],
            "reponame": repository,
            "urlprefix": "https://dl-cdn.alpinelinux.org/alpine",
            "distroversion": branch,
            "packages": [
                {"pkg": {"name": name, "secfixes": fixes}}
                for name, fixes in packages.items()
            ],
        }
    ).encode()


def alpine_index(branches=("v3.20",)):
    """SecDB's index page linking the given branches and `edge`."""
    links = "".join(f'<a href="{b}/">{b}/</a>\n' for b in branches)
    return (
        '<html><body><pre><a href="../">../</a>\n'
        f'<a href="edge/">edge/</a>\n{links}</pre></body></html>'
    ).encode()


UBUNTU_BASE = "https://security-metadata.canonical.com/oval/"
UBUNTU_FILLER = 5_000
"""Empty CVE definitions added to a fake Ubuntu file, so it passes the
whole-file floor (`ubuntu.MIN_DEFINITIONS`)."""


# As Canonical writes them (real file, 2026-12-17): `needs-triage` carries the
# priority, `deferred` says so.
_VEX_NOTES = {
    "under_investigation": (
        "Ubuntu Security Team classified this CVE as of Medium priority."
    ),
    "deferred": (
        "This package (for the given release) is vulnerable to the CVE, the"
        " problem is understood, but it is currently deferred."
    ),
}


def ubuntu_vex_archive(statuses=None, filler=0):
    """A small `vex-all.tar.xz` of Ubuntu VEX documents.

    Args:
        statuses: {CVE ID: [(status, release, package), ...]}, where status is
            an OpenVEX one, or `deferred` for Canonical's deferred (written as
            `under_investigation`). A CVE with none still gets a document.
        filler: How many CVE documents with no statement to add.

    Returns:
        The archive's bytes, the same for the same arguments.
    """
    statuses = {} if statuses is None else statuses
    buffer = io.BytesIO()
    documents = dict(statuses)
    for number in range(filler):
        documents[f"CVE-2098-{number + 1:04d}"] = []
    with tarfile.open(fileobj=buffer, mode="w:xz") as tar:
        for cve_id, entries in sorted(documents.items()):
            document = json.dumps(
                {
                    "@context": "https://openvex.dev/ns/v0.2.0",
                    "statements": [
                        {
                            "vulnerability": {"name": cve_id},
                            "status": (
                                "under_investigation"
                                if status == "deferred"
                                else status
                            ),
                            "status_notes": _VEX_NOTES.get(status, ""),
                            "products": [
                                {
                                    "@id": f"pkg:deb/ubuntu/{package}@1?"
                                    f"arch=amd64&distro={release}"
                                }
                            ],
                        }
                        for status, release, package in entries
                    ],
                }
            ).encode()
            year = cve_id.split("-")[1]
            info = tarfile.TarInfo(f"vex/cve/{year}/{cve_id}.json")
            info.size = len(document)
            tar.addfile(info, io.BytesIO(document))
    return buffer.getvalue()


def ubuntu_url(codename="jammy"):
    return f"{UBUNTU_BASE}com.ubuntu.{codename}.cve.oval.xml.bz2"


def _joined(parts):
    return "".join(parts)


def _kernel_definition(ns, codename, number, entry, definitions, tests, states):
    """Adds one kernel definition: an OR of one branch per flavour.

    A branch is `{"source", "series", "flavours", "fix"}`; a `fix` (the
    ABI, `5.15.0-53`) ANDs a version test with the running-kernel test.
    """
    criteria = []
    for index, branch in enumerate(entry["branches"]):
        base = 7000000 + number * 1000 + index * 10
        source = branch["source"]
        dash = "\\" + "-"  # One backslash and a dash, as the data writes it.
        flavours = "|".join(
            dash + f.replace("-", dash) for f in branch["flavours"]
        )
        tests.append(
            f'<unix-def:uname_test id="{ns}:tst:{base}" version="1"'
            ' check="at least one">'
            f'<unix-def:object object_ref="{ns}:obj:200" />'
            f'<unix-def:state state_ref="{ns}:ste:{base}" />'
            "</unix-def:uname_test>"
        )
        pattern = (
            branch["series"].replace(".", "\\.") + "\\-\\d+(" + flavours + ")"
        )
        states.append(
            f'<unix-def:uname_state id="{ns}:ste:{base}" version="1">'
            f'<unix-def:os_release operation="pattern match">{pattern}'
            "</unix-def:os_release></unix-def:uname_state>"
        )
        running = (
            f'<criterion test_ref="{ns}:tst:{base}"'
            f" comment=\"Is kernel '{source}' running?\" />"
        )
        if branch.get("fix") is None:
            criteria.append(running)
            continue
        fix = branch["fix"]
        fixed_comment = (
            f"'{source}' kernel in {codename} was vulnerable but has been"
            f" fixed (note: '{fix}.1')."
        )
        tests.append(
            f'<ind-def:variable_test id="{ns}:tst:{base + 1}" version="1"'
            ' check="all">'
            f'<ind-def:object object_ref="{ns}:obj:210" />'
            f'<ind-def:state state_ref="{ns}:ste:{base + 1}" />'
            "</ind-def:variable_test>"
        )
        states.append(
            f'<ind-def:variable_state id="{ns}:ste:{base + 1}" version="1">'
            f'<ind-def:value datatype="debian_evr_string" operation='
            f'"less than">0:{branch["fix"]}</ind-def:value>'
            "</ind-def:variable_state>"
        )
        criteria.append(
            '<criteria operator="AND">'
            + running
            + f'<criterion test_ref="{ns}:tst:{base + 1}"'
            f' comment="{fixed_comment}" />'
            "</criteria>"
        )
    definitions.append(
        f'<definition id="{ns}:def:{3000 + number}" class="vulnerability"'
        ' version="1"><metadata>'
        f'<reference source="CVE" ref_id="{entry["cve"]}" ref_url="x" />'
        "</metadata><criteria>"
        f'<criteria operator="OR">{"".join(criteria)}</criteria>'
        "</criteria></definition>"
    )


def ubuntu_xml(codename, entries, filler, kernel, kernels=()):
    """The OVAL text of a fake Ubuntu file, in the real shape."""
    ns = f"oval:com.ubuntu.{codename}"
    definitions, tests, objects, states, variables = [], [], [], [], []
    definitions.append(
        f'<definition id="{ns}:def:100" class="inventory" version="1">'
        "<metadata><title>installed</title></metadata>"
        f'<criteria><criterion test_ref="{ns}:tst:100"'
        ' comment="The host is part of the unix family." /></criteria>'
        "</definition>"
    )
    for number, entry in enumerate(entries, start=1):
        cve = entry["cve"]
        source = entry.get("source", entry["binaries"][0])
        pocket = entry.get("pocket", codename)
        fix = entry.get("fix")
        item = 1000 + number
        status = (
            f"is affected and has been fixed (note: '{fix}')"
            if fix
            else "might be affected and may need fixing"
        )
        comment = entry.get(
            "comment", f"{source} source package in {pocket}, {status}."
        )
        definitions.append(
            f'<definition id="{ns}:def:{item}" class="vulnerability"'
            ' version="1"><metadata>'
            f"<title>{cve} on Ubuntu</title>"
            f'<reference source="CVE" ref_id="{cve}" ref_url="x" />'
            "</metadata><criteria>"
            f'<extend_definition definition_ref="{ns}:def:100" />'
            '<criteria operator="OR">'
            f'<criterion test_ref="{ns}:tst:{item}" comment="{comment}" />'
            + (
                f'<criterion test_ref="{ns}:tst:9{item}"'
                ' comment="Is kernel linux-image running?" />'
                if kernel
                else ""
            )
            + "</criteria></criteria></definition>"
        )
        state = (
            f'<linux-def:state state_ref="{ns}:ste:{item}" />' if fix else ""
        )
        tests.append(
            f'<linux-def:dpkginfo_test id="{ns}:tst:{item}" version="1"'
            ' check="at least one">'
            f'<linux-def:object object_ref="{ns}:obj:{item}" />{state}'
            "</linux-def:dpkginfo_test>"
        )
        objects.append(
            f'<linux-def:dpkginfo_object id="{ns}:obj:{item}" version="1">'
            f'<linux-def:name var_ref="{ns}:var:{item}" var_check="at least'
            ' one" /></linux-def:dpkginfo_object>'
        )
        if fix:
            states.append(
                f'<linux-def:dpkginfo_state id="{ns}:ste:{item}" version="1">'
                '<linux-def:evr datatype="debian_evr_string"'
                f' operation="{entry.get("operation", "less than")}">'
                f"{fix}</linux-def:evr></linux-def:dpkginfo_state>"
            )
        values = "".join(f"<value>{b}</value>" for b in entry["binaries"])
        variables.append(
            f'<constant_variable id="{ns}:var:{item}" version="1"'
            f' datatype="string">{values}</constant_variable>'
        )
    uname_object = f'<unix-def:uname_object id="{ns}:obj:200" version="1" />'
    objects.append(uname_object)
    objects.append(
        f'<ind-def:variable_object id="{ns}:obj:210" version="1">'
        f"<ind-def:var_ref>{ns}:var:200</ind-def:var_ref>"
        "</ind-def:variable_object>"
    )
    variables.append(
        f'<local_variable id="{ns}:var:200" version="1"'
        ' datatype="debian_evr_string"><concat>'
        "<literal_component>0:</literal_component>"
        '<regex_capture pattern="^([\\d|\\.]+-\\d+)[-|\\w]+$">'
        f'<object_component object_ref="{ns}:obj:200"'
        ' item_field="os_release" /></regex_capture></concat>'
        "</local_variable>"
    )
    for number, entry in enumerate(kernels, start=1):
        _kernel_definition(
            ns, codename, number, entry, definitions, tests, states
        )
    for number in range(filler):
        item = 500000 + number
        definitions.append(
            f'<definition id="{ns}:def:{item}" class="vulnerability"'
            ' version="1"><metadata>'
            f'<reference source="CVE" ref_id="CVE-2098-{item}" ref_url="x" />'
            "</metadata></definition>"
        )
    return (
        '<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/'
        'oval-definitions-5" xmlns:linux-def="http://oval.mitre.org/'
        'XMLSchema/oval-definitions-5#linux" xmlns:unix-def="http://oval.'
        'mitre.org/XMLSchema/oval-definitions-5#unix" xmlns:ind-def="http:'
        '//oval.mitre.org/XMLSchema/oval-definitions-5#independent">'
        "<generator><product_name>fake</product_name></generator>"
        f"<definitions>{_joined(definitions)}</definitions>"
        f"<tests>{_joined(tests)}</tests>"
        f"<objects>{_joined(objects)}</objects>"
        f"<states>{_joined(states)}</states>"
        f"<variables>{_joined(variables)}</variables>"
        "</oval_definitions>"
    )


def ubuntu_oval(
    entries=None,
    codename="jammy",
    filler=UBUNTU_FILLER,
    kernel=False,
    kernels=(),
):
    """One Ubuntu release's CVE OVAL file in the real shape, packed.

    Args:
        entries: A list of dicts: `cve`, `binaries`, and optionally `fix`
            (None for "may need fixing"), `source`, `pocket` (default the
            release; `esm-apps/jammy` for Ubuntu Pro), `comment` (replaces
            the criterion comment) and `operation` (default `less than`).
            The default fixes CVE-2099-0001 in `libexpat1` and `expat` at
            `2.4.7-1ubuntu0.3`.
        codename: The release the IDs and pockets belong to.
        filler: How many empty CVE definitions to add.
        kernel: Add a running-kernel criterion to each entry, as the real
            file has for kernels; it is not read.
        kernels: Kernel definitions: dicts `cve` and `branches`, each branch
            `source` (`linux-aws`), `series` (`5.15.0`), `flavours`
            (`["aws"]`) and `fix` (the ABI, `5.15.0-1023`, or None for a
            flavour with no fix listed).

    Returns:
        The bzip2-packed XML.
    """
    if entries is None:
        entries = [
            {
                "cve": "CVE-2099-0001",
                "binaries": ["libexpat1", "expat"],
                "fix": "2.4.7-1ubuntu0.3",
            }
        ]
    return bz2.compress(
        ubuntu_xml(codename, entries, filler, kernel, kernels).encode()
    )


class Fetcher:
    """Serves every feed from fixtures and records each call.

    Attributes:
        calls: `(url, max_bytes)` for every request.
        vex_cves: CVEs Red Hat "has a file" for; others answer 404.
        archive: The bytes the bulk archive consists of (also what the
            `.sha256` file is computed from).
        overrides: URL substring to bytes (or an exception to raise).
        amazon: Release short name (`amazon-linux-2`) to the advisories file
            to serve for that release instead of the default one.
        debian: The Debian tracker bytes to serve.
        alpine: Branch to `{repository: bytes}`; the index lists these
            branches, and a repository not given answers 404.
        ubuntu: Codename to the OVAL file to serve; one not given answers
            404.
        ubuntu_vex: The Ubuntu VEX archive to serve (`ubuntu_vex_archive`).
    """

    def __init__(self, vex_cves=(VEX_CVE,), archive=None):
        self.calls = []
        self.vex_cves = set(vex_cves)
        self.archive = archive if archive is not None else archive_for([])
        self.overrides = {}
        self.amazon = {}
        self.debian = debian_tracker()
        self.alpine = {
            "v3.20": {"main": alpine_file("v3.20", "main")},
        }
        self.ubuntu = {
            "focal": ubuntu_oval(codename="focal"),
            "jammy": ubuntu_oval(),
            "noble": ubuntu_oval(codename="noble"),
        }
        self.ubuntu_vex = ubuntu_vex_archive()
        self.debian_osv = _default_debian_osv()
        self.debian_list = _default_debian_list()

    def __call__(self, url, max_bytes):
        self.calls.append((url, max_bytes))
        for part, body in self.overrides.items():
            if part in url:
                if isinstance(body, Exception):
                    raise body
                return body
        amazon = amazon_response(url, self.amazon)
        if amazon is not None:
            return amazon
        if url == DEBIAN_URL:
            return self.debian
        if url == ubuntu_vex.URL:
            return self.ubuntu_vex
        if url == debian_osv.URL:
            return self.debian_osv
        if url == debian_cve_list.URL:
            return self.debian_list
        if url.startswith(UBUNTU_BASE):
            codename = url[len(UBUNTU_BASE) :].split(".")[2]
            if codename not in self.ubuntu:
                raise errors.NotFoundError("no file at that address")
            return self.ubuntu[codename]
        if url == ALPINE_BASE + "/":
            return alpine_index(tuple(self.alpine))
        if url.startswith(ALPINE_BASE + "/"):
            branch, name = url[len(ALPINE_BASE) + 1 :].split("/", 1)
            body = self.alpine.get(branch, {}).get(name.removesuffix(".json"))
            if body is None:
                raise errors.NotFoundError("no file at that address")
            return body
        if "known_exploited" in url:
            return _read("kev_sample.json")
        if "epss" in url:
            return gzip.compress(_read("epss_sample.csv"), mtime=0)
        if "endoflife.date" in url:
            return _read("endoflife_sample.json")
        if url == redhat_csaf.CHANGES_URL:
            return b""
        if url == redhat_archive.LATEST_URL:
            return ARCHIVE_NAME.encode() + b"\n"
        if url == ARCHIVE_URL + ".sha256":
            digest = hashlib.sha256(self.archive).hexdigest()
            return f"{digest}  {ARCHIVE_NAME}".encode()
        cve_id = url.rsplit("/", 1)[1].removesuffix(".json").upper()
        if cve_id in self.vex_cves:
            return vex_for(cve_id)
        raise errors.NotFoundError("no file at that address")

    @property
    def urls(self):
        return [url for url, _ in self.calls]


class Downloader:
    """A fake file download that can be interrupted and continued.

    Like the real one, it continues from the size of the file already on
    disk. `stop_after` makes the first call write that many bytes and then
    fail, as a dropped connection would.
    """

    def __init__(self, content, stop_after=None):
        self.content = content
        self.stop_after = stop_after
        self.calls = []

    def __call__(self, url, destination, max_bytes):
        offset = destination.stat().st_size if destination.exists() else 0
        self.calls.append((url, offset, max_bytes))
        end = len(self.content)
        failing = self.stop_after is not None
        if failing:
            end, self.stop_after = self.stop_after, None
        with destination.open("ab" if offset else "wb") as handle:
            handle.write(self.content[offset:end])
        if failing:
            raise errors.FetchError("request failed: ConnectionResetError")
