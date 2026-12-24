"""Canonical's Ubuntu VEX document of one CVE (V4-D22).

The document is untrusted: it must be OpenVEX JSON of the CVE asked for, within
caps, and an unreadable product is skipped, never guessed. Synthetic data only
(`CVE-2099-*`). The shape follows a real document read on 2026-12-17.
"""

import io
import json
import tarfile

import pytest

from patchtrain.feeds import errors
from patchtrain.feeds import ubuntu_vex

_CVE = "CVE-2099-0001"
_CONTEXT = "https://openvex.dev/ns/v0.2.0"


def _purl(name, release="jammy", pocket="", arch="amd64"):
    distro = f"{pocket}/{release}" if pocket else release
    return f"pkg:deb/ubuntu/{name}@1.0-1?arch={arch}&distro={distro}"


def _statement(status, *products, cve=_CVE, notes="Priority notes."):
    return {
        "vulnerability": {"@id": f"https://example.invalid/{cve}", "name": cve},
        "timestamp": "2099-01-01T00:00:00Z",
        "products": [{"@id": product} for product in products],
        "status": status,
        "status_notes": notes,
    }


def _document(*statements, **changes):
    document = {
        "@context": _CONTEXT,
        "@id": "https://example.invalid/vex",
        "author": "Canonical Ltd.",
        "version": 1,
        "statements": list(statements),
    }
    document.update(changes)
    return json.dumps(document).encode()


def _parse(data, cve=_CVE):
    return ubuntu_vex.parse(data, cve)


# --- what it reads ----------------------------------------------------------


@pytest.mark.parametrize(
    "status",
    ["under_investigation", "affected", "fixed", "not_affected"],
)
def test_reads_the_status_of_a_binary_in_a_release(status):
    vex = _parse(_document(_statement(status, _purl("libc-bin"))))
    assert vex.status("jammy", "libc-bin") == status


def test_reads_each_release_separately():
    vex = _parse(
        _document(
            _statement("under_investigation", _purl("libc-bin", "jammy")),
            _statement("affected", _purl("libc-bin", "noble")),
        )
    )
    assert vex.status("jammy", "libc-bin") == "under_investigation"
    assert vex.status("noble", "libc-bin") == "affected"


def test_a_binary_it_does_not_name_has_no_status():
    vex = _parse(_document(_statement("affected", _purl("libc-bin"))))
    assert vex.status("jammy", "libssl3") is None
    assert vex.status("focal", "libc-bin") is None


def test_the_source_package_is_read_too():
    vex = _parse(
        _document(
            _statement("under_investigation", _purl("glibc", arch="source"))
        )
    )
    assert vex.status("jammy", "glibc") == "under_investigation"


def test_a_pro_pocket_is_not_the_releases_own_status():
    vex = _parse(
        _document(
            _statement("affected", _purl("libc-bin", "focal", "esm-infra"))
        )
    )
    assert vex.status("focal", "libc-bin") is None
    assert vex.status("focal", "libc-bin", pocket="esm-infra") == "affected"


def test_two_statements_that_disagree_give_no_status():
    vex = _parse(
        _document(
            _statement("affected", _purl("libc-bin")),
            _statement("under_investigation", _purl("libc-bin")),
        )
    )
    assert vex.status("jammy", "libc-bin") is None


def test_two_statements_that_agree_give_that_status():
    vex = _parse(
        _document(
            _statement("affected", _purl("libc-bin", arch="amd64")),
            _statement("affected", _purl("libc-bin", arch="arm64")),
        )
    )
    assert vex.status("jammy", "libc-bin") == "affected"


def test_products_of_other_vendors_and_unreadable_ones_are_skipped():
    vex = _parse(
        _document(
            _statement(
                "affected",
                "pkg:rpm/redhat/openssl@3.0?arch=x86_64",
                "pkg:deb/ubuntu/bad name@1?distro=jammy",
                "pkg:deb/ubuntu/libc-bin@1.0-1?arch=amd64",
                "not a purl",
                _purl("libc-bin"),
            )
        )
    )
    assert vex.status("jammy", "libc-bin") == "affected"
    assert vex.skipped == 4


def test_an_unknown_status_word_is_skipped_not_guessed():
    vex = _parse(_document(_statement("exploded", _purl("libc-bin"))))
    assert vex.status("jammy", "libc-bin") is None
    assert vex.skipped == 1


def test_a_statement_about_another_cve_is_skipped():
    vex = _parse(
        _document(
            _statement("affected", _purl("libc-bin"), cve="CVE-2099-0002")
        )
    )
    assert vex.status("jammy", "libc-bin") is None


# --- what it refuses --------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"not json",
        b"[]",
        b'{"statements": "x"}',
        json.dumps({"@context": "https://example.invalid/other"}).encode(),
        _document(_statement("affected", _purl("a")), **{"@context": 3}),
        _document(**{"statements": {}}),
    ],
)
def test_a_document_that_is_not_openvex_is_refused(data):
    with pytest.raises(errors.FeedFormatError):
        _parse(data)


def test_a_repeated_key_is_refused():
    data = (
        b'{"@context": "'
        + _CONTEXT.encode()
        + b'", "statements": [], "statements": []}'
    )
    with pytest.raises(errors.FeedFormatError):
        _parse(data)


def test_a_bad_cve_id_is_refused_before_anything_is_read():
    with pytest.raises(errors.FeedFormatError):
        _parse(_document(), cve="not-a-cve")


def test_too_large_a_document_is_refused():
    data = b" " * (ubuntu_vex.MAX_DOCUMENT_BYTES + 1)
    with pytest.raises(errors.FeedFormatError):
        _parse(data)


def test_too_many_products_are_refused(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MAX_PRODUCTS", 2)
    data = _document(_statement("affected", _purl("a"), _purl("b"), _purl("c")))
    with pytest.raises(errors.FeedFormatError):
        _parse(data)


def test_messages_never_repeat_the_document():
    secret = "SECRET-TEXT-THAT-MUST-NOT-APPEAR"
    with pytest.raises(errors.FeedFormatError) as caught:
        _parse(json.dumps({"@context": secret}).encode())
    assert secret not in str(caught.value)


# --- what the real file showed (2026-12-17) ----------------------------------


@pytest.mark.parametrize(
    ("distro", "release", "pocket"),
    [
        ("jammy", "jammy", ""),
        ("esm-infra/focal", "focal", "esm-infra"),
        ("esm-infra-legacy/xenial", "xenial", "esm-infra-legacy"),
        ("realtime/jammy", "jammy", "realtime"),
        ("fips-preview/jammy", "jammy", "fips-preview"),
        ("trusty/esm", "trusty", "esm"),
    ],
)
def test_every_pocket_spelling_of_the_real_file_is_read(
    distro, release, pocket
):
    product = f"pkg:deb/ubuntu/libc-bin@1.0-1?arch=amd64&distro={distro}"
    vex = _parse(_document(_statement("affected", product)))
    assert vex.status(release, "libc-bin", pocket=pocket) == "affected"
    assert vex.skipped == 0


def test_the_largest_real_document_fits_the_caps():
    # 17.4 MB with the most products, read on 2026-12-17.
    assert ubuntu_vex.MAX_DOCUMENT_BYTES >= 64 * 1024 * 1024
    assert ubuntu_vex.MAX_PRODUCTS >= 1_000_000


# --- the archive and its extract ----------------------------------------------


def _archive(documents, extra=(), compression="xz"):
    """A `vex-all.tar.xz` of {CVE ID: document bytes}, plus extra members."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=f"w:{compression}") as tar:
        for cve_id, data in documents.items():
            year = cve_id.split("-")[1]
            info = tarfile.TarInfo(f"vex/cve/{year}/{cve_id}.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info, data in extra:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buffer.getvalue()


def _doc(*statements, cve=_CVE):
    return _document(
        *(
            _statement(status, *products, cve=cve)
            for status, *products in statements
        )
    )


@pytest.fixture(autouse=True)
def _small_archives(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MIN_DOCUMENTS", 1)


def test_the_extract_keeps_only_what_the_decision_reads():
    archive = _archive(
        {
            "CVE-2099-0001": _doc(
                ("under_investigation", _purl("libc-bin", "jammy")),
                ("under_investigation", _purl("glibc", "noble", arch="source")),
                ("affected", _purl("libssl3", "jammy")),
                (
                    "under_investigation",
                    _purl("libc-bin", "focal", "esm-infra"),
                ),
            ),
            "CVE-2099-0002": _doc(
                (
                    "fixed",
                    _purl("libc-bin", "jammy"),
                ),
                cve="CVE-2099-0002",
            ),
        }
    )
    triage = ubuntu_vex.from_extract(
        ubuntu_vex.extract(archive, ("jammy", "noble"))
    )
    assert triage.under_investigation("CVE-2099-0001", "jammy", "libc-bin")
    assert triage.under_investigation("CVE-2099-0001", "noble", "glibc")
    assert not triage.under_investigation("CVE-2099-0001", "jammy", "libssl3")
    assert not triage.under_investigation("CVE-2099-0001", "focal", "libc-bin")
    assert not triage.under_investigation("CVE-2099-0002", "jammy", "libc-bin")
    assert not triage.under_investigation("CVE-2099-0003", "jammy", "libc-bin")
    assert triage.documents == 2


def test_the_extract_is_the_same_bytes_every_time():
    archive = _archive(
        {
            "CVE-2099-0002": _doc(
                ("under_investigation", _purl("b"), _purl("a")),
                cve="CVE-2099-0002",
            ),
            "CVE-2099-0001": _doc(("under_investigation", _purl("c"))),
        }
    )
    assert ubuntu_vex.extract(archive, ("jammy",)) == ubuntu_vex.extract(
        archive, ("jammy",)
    )


def test_a_conflicting_cve_is_not_under_investigation():
    archive = _archive(
        {
            "CVE-2099-0001": _doc(
                ("under_investigation", _purl("libc-bin")),
                ("affected", _purl("libc-bin")),
            )
        }
    )
    triage = ubuntu_vex.from_extract(ubuntu_vex.extract(archive, ("jammy",)))
    assert not triage.under_investigation("CVE-2099-0001", "jammy", "libc-bin")


@pytest.mark.parametrize(
    "build",
    [
        lambda: b"not an archive",
        lambda: b"",
        lambda: _archive({}),
        lambda: _archive({"CVE-2099-0001": _doc()}, compression="gz"),
    ],
)
def test_an_archive_that_is_not_the_feed_is_refused(build):
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(build(), ("jammy",))


@pytest.mark.parametrize(
    "name", ["../evil.json", "/abs/evil.json", "vex/cve/2099/../../evil.json"]
)
def test_a_member_outside_the_directory_is_refused(name):
    info = tarfile.TarInfo(name)
    info.size = 2
    archive = _archive({"CVE-2099-0001": _doc()}, extra=[(info, b"{}")])
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(archive, ("jammy",))


@pytest.mark.parametrize(
    "kind", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE]
)
def test_a_link_or_device_member_is_refused(kind):
    info = tarfile.TarInfo("vex/cve/2099/CVE-2099-0009.json")
    info.type = kind
    info.linkname = "/etc/passwd"
    archive = _archive({"CVE-2099-0001": _doc()}, extra=[(info, None)])
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(archive, ("jammy",))


def test_too_many_members_are_refused(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MAX_MEMBERS", 2)
    archive = _archive({f"CVE-2099-000{n}": _doc() for n in range(1, 5)})
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(archive, ("jammy",))


def test_too_much_unpacked_data_is_refused(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MAX_UNPACKED_BYTES", 100)
    archive = _archive({"CVE-2099-0001": _doc(("affected", _purl("a")))})
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(archive, ("jammy",))


def test_a_document_of_another_cve_than_its_name_is_skipped_and_counted():
    archive = _archive(
        {
            "CVE-2099-0001": _doc(
                ("under_investigation", _purl("a")), cve="CVE-2099-0002"
            )
        }
    )
    triage = ubuntu_vex.from_extract(ubuntu_vex.extract(archive, ("jammy",)))
    assert not triage.under_investigation("CVE-2099-0001", "jammy", "a")
    assert not triage.under_investigation("CVE-2099-0002", "jammy", "a")


def test_many_unreadable_documents_refuse_the_file(monkeypatch):
    monkeypatch.setattr(ubuntu_vex, "MIN_REFUSED_ALLOWED", 2)
    bad = {f"CVE-2099-000{n}": b"not json" for n in range(1, 4)}
    bad["CVE-2099-0009"] = _doc(("affected", _purl("a")), cve="CVE-2099-0009")
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.extract(_archive(bad), ("jammy",))


def test_a_few_unreadable_documents_are_skipped():
    docs = {"CVE-2099-0001": b"not json"}
    docs["CVE-2099-0002"] = _doc(
        ("under_investigation", _purl("a")), cve="CVE-2099-0002"
    )
    triage = ubuntu_vex.from_extract(
        ubuntu_vex.extract(_archive(docs), ("jammy",))
    )
    assert triage.under_investigation("CVE-2099-0002", "jammy", "a")


def _extract_with(by_release):
    return json.dumps(
        {"format": 1, "documents": 1, "cves": {_CVE: by_release}}
    ).encode()


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"[]",
        b'{"format": 99, "documents": 1, "cves": {}}',
        b'{"format": 1, "documents": 1, "cves": []}',
        b'{"format": 1, "documents": 1, "cves": {"bad": {}}}',
        b'{"format": 1, "documents": 1, "cves": {"CVE-2099-0001": 1}}',
        _extract_with({"jammy": "x"}),
        _extract_with({"jammy": [3]}),
        _extract_with({"BAD": ["a"]}),
    ],
)
def test_a_bad_extract_is_refused(content):
    with pytest.raises(errors.FeedFormatError):
        ubuntu_vex.from_extract(content)


# --- needs-triage and deferred are told apart by the notes --------------------

_PRIORITY = "Ubuntu Security Team classified this CVE as of Low priority."
_DEFERRED = (
    "This package (for the given release) is vulnerable to the CVE, the problem"
    " is understood, but it is currently deferred. CVE Notes: upstream says so."
)


def test_a_deferred_cve_is_told_from_one_not_yet_evaluated():
    vex = _parse(
        _document(
            _statement("under_investigation", _purl("a"), notes=_DEFERRED),
            _statement(
                "under_investigation",
                _purl("b"),
                notes=_PRIORITY,
            ),
        )
    )
    assert vex.status("jammy", "a") == "deferred"
    assert vex.status("jammy", "b") == "under_investigation"


@pytest.mark.parametrize("notes", ["", None, 3, "DEFERRED, says the note"])
def test_the_notes_only_matter_for_under_investigation(notes):
    statement = _statement("affected", _purl("a"))
    statement["status_notes"] = notes
    assert _parse(_document(statement)).status("jammy", "a") == "affected"


def test_a_missing_or_odd_note_leaves_it_under_investigation():
    for notes in ("", None, 3):
        statement = _statement("under_investigation", _purl("a"))
        statement["status_notes"] = notes
        vex = _parse(_document(statement))
        assert vex.status("jammy", "a") == "under_investigation"


def test_the_extract_leaves_a_deferred_cve_out():
    archive = _archive(
        {
            "CVE-2099-0001": _doc(("under_investigation", _purl("a"))),
            "CVE-2099-0002": _document(
                _statement(
                    "under_investigation",
                    _purl("a"),
                    cve="CVE-2099-0002",
                    notes=_DEFERRED,
                )
            ),
        }
    )
    triage = ubuntu_vex.from_extract(ubuntu_vex.extract(archive, ("jammy",)))
    assert triage.under_investigation("CVE-2099-0001", "jammy", "a")
    assert not triage.under_investigation("CVE-2099-0002", "jammy", "a")


def test_an_extract_of_the_first_format_is_not_read():
    assert ubuntu_vex.EXTRACT_FORMAT == 2
