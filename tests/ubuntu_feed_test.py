"""Canonical's Ubuntu CVE OVAL file (spec v0.2b T16a, V2B-D24).

The file is untrusted: it is checked as safe bzip2 and XML, it must be the
release asked for, its parts are capped, and an unusable package criterion is
counted, never guessed. Synthetic data only (`CVE-2099-*`, `CVE-2098-*`).
"""

import bz2
import datetime

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import errors
from patchtrain.feeds import ubuntu
from patchtrain.services import feeds as feed_service
from patchtrain.store import db

_JAMMY = enums.FeedName.UBUNTU_JAMMY
_NOBLE = enums.FeedName.UBUNTU_NOBLE
_FIX = "2.4.7-1ubuntu0.3"
_NOW = datetime.datetime(2099, 1, 15, tzinfo=datetime.timezone.utc)


def _entry(**changes):
    entry = {"cve": "CVE-2099-0001", "binaries": ["libexpat1", "expat"]}
    entry["fix"] = _FIX
    entry.update(changes)
    return entry


def _index(data, binaries=("libexpat1", "expat", "nodejs")):
    return ubuntu.index(data, _JAMMY, binaries)


def _xml(text):
    return bz2.compress(text.encode())


# --- reading ---------------------------------------------------------------


def test_a_fix_is_kept_for_every_binary_of_the_source():
    data = feed_fakes.ubuntu_oval([_entry()])
    found = _index(data)
    expected = (ubuntu.Statement(_FIX, "jammy"),)
    assert found.statements("libexpat1", "CVE-2099-0001") == expected
    assert found.statements("expat", "CVE-2099-0001") == expected
    assert not found.statements("expat", "CVE-2099-0002")
    assert not found.statements("libexpat1-dev", "CVE-2099-0001")


def test_a_test_with_no_state_is_a_statement_with_no_fix():
    data = feed_fakes.ubuntu_oval([_entry(fix=None)])
    assert _index(data).statements("expat", "CVE-2099-0001") == (
        ubuntu.Statement(None, "jammy"),
    )


@pytest.mark.parametrize("pocket", ["esm-apps/jammy", "esm-infra/jammy"])
def test_an_esm_pocket_is_kept_and_needs_ubuntu_pro(pocket):
    data = feed_fakes.ubuntu_oval([_entry(pocket=pocket)])
    (found,) = _index(data).statements("expat", "CVE-2099-0001")
    assert (found.pocket, found.needs_pro) == (pocket, True)
    assert not ubuntu.Statement(_FIX, "jammy").needs_pro


def test_only_the_named_binaries_are_kept():
    data = feed_fakes.ubuntu_oval(
        [_entry(), _entry(cve="CVE-2099-0002", binaries=["curl"])]
    )
    found = ubuntu.index(data, _JAMMY, {"curl"})
    assert not found.statements("expat", "CVE-2099-0001")
    assert found.statements("curl", "CVE-2099-0002") == (
        ubuntu.Statement(_FIX, "jammy"),
    )


def test_two_criteria_for_one_binary_keep_both_and_drop_repeats():
    data = feed_fakes.ubuntu_oval(
        [
            _entry(),
            _entry(),  # the same statement again
            _entry(fix="2.4.7-1ubuntu0.4", pocket="esm-apps/jammy"),
        ]
    )
    assert _index(data).statements("expat", "CVE-2099-0001") == (
        ubuntu.Statement(_FIX, "jammy"),
        ubuntu.Statement("2.4.7-1ubuntu0.4", "esm-apps/jammy"),
    )


def test_the_summary_counts_definitions_cves_and_skipped_criteria():
    data = feed_fakes.ubuntu_oval(
        [_entry(), _entry(cve="CVE-2099-0002", fix=None)], kernel=True
    )
    assert ubuntu.validate(data, _JAMMY) == ubuntu.Summary(
        definitions=feed_fakes.UBUNTU_FILLER + 2,
        cves=2,
        package_criteria=2,
        refused=0,
        other_criteria=2,  # the running-kernel criteria, not read
    )


def test_the_release_and_its_address():
    release = ubuntu.RELEASES[_JAMMY]
    assert (release.version, release.codename) == ("22.04", "jammy")
    assert release.url == feed_fakes.ubuntu_url("jammy")
    noble = ubuntu.RELEASES[_NOBLE]
    assert (noble.version, noble.codename) == ("24.04", "noble")
    assert noble.url == feed_fakes.ubuntu_url("noble")
    focal = ubuntu.RELEASES[enums.FeedName.UBUNTU_FOCAL]
    assert (focal.version, focal.codename) == ("20.04", "focal")
    assert ubuntu.BY_VERSION == {
        "20.04": enums.FeedName.UBUNTU_FOCAL,
        "22.04": _JAMMY,
        "24.04": _NOBLE,
    }


# --- unusable parts are counted, not guessed -------------------------------


@pytest.mark.parametrize(
    ("changes", "read"),
    [
        ({"binaries": ["Not-A-Name"], "source": "expat"}, 2),
        ({"binaries": ["ok", "bad name"], "source": "expat"}, 2),
        ({"fix": "1.0 2"}, 2),  # a space
        ({"fix": "1.0;2"}, 2),
        ({"operation": "greater than"}, 2),
        # Another release's pocket is refused before it is read.
        ({"pocket": "esm-apps/focal"}, 1),
    ],
)
def test_an_unusable_criterion_is_counted_and_skipped(changes, read):
    data = feed_fakes.ubuntu_oval([_entry(), _entry(**changes)])
    summary = ubuntu.validate(data, _JAMMY)
    assert (summary.package_criteria, summary.refused) == (read, 1)
    found = _index(data, ("expat", "libexpat1", "ok"))
    assert found.statements("expat", "CVE-2099-0001") == (
        ubuntu.Statement(_FIX, "jammy"),
    )
    assert not found.statements("ok", "CVE-2099-0001")


def test_a_criterion_with_another_comment_is_not_a_package_criterion():
    data = feed_fakes.ubuntu_oval(
        [_entry(), _entry(cve="CVE-2099-0002", comment="something else")]
    )
    summary = ubuntu.validate(data, _JAMMY)
    assert (summary.package_criteria, summary.other_criteria) == (1, 1)
    assert not _index(data).statements("expat", "CVE-2099-0002")


def test_too_many_unusable_criteria_refuse_the_file():
    bad = [
        _entry(cve=f"CVE-2099-{n:04d}", binaries=["Bad"], source="bad")
        for n in range(10)
    ]
    data = feed_fakes.ubuntu_oval(bad)
    with pytest.raises(errors.FeedFormatError) as caught:
        ubuntu.validate(data, _JAMMY)
    assert str(caught.value) == (
        "Ubuntu OVAL: too many package criteria in the file cannot be read"
    )


def test_nine_unusable_criteria_are_skipped():
    bad = [
        _entry(cve=f"CVE-2099-{n:04d}", binaries=["Bad"], source="bad")
        for n in range(9)
    ]
    assert ubuntu.validate(feed_fakes.ubuntu_oval(bad), _JAMMY).refused == 9


# --- whole-file rules -------------------------------------------------------


def _refused(data):
    with pytest.raises(errors.FeedFormatError) as caught:
        ubuntu.validate(data, _JAMMY)
    return str(caught.value).removeprefix("Ubuntu OVAL: ")


def test_another_release_is_refused():
    data = feed_fakes.ubuntu_oval([_entry(pocket="noble")], codename="noble")
    assert _refused(data) == "the file is not for this release"


def test_one_foreign_id_is_enough_to_refuse():
    text = feed_fakes.ubuntu_xml(
        "jammy", [_entry()], feed_fakes.UBUNTU_FILLER, False
    ).replace(
        'id="oval:com.ubuntu.jammy:obj:1001"',
        'id="oval:com.ubuntu.noble:obj:1001"',
    )
    assert _refused(_xml(text)) == "the file is not for this release"


def test_too_few_definitions_are_refused():
    data = feed_fakes.ubuntu_oval([_entry()], filler=100)
    assert (
        _refused(data)
        == "the file has too few definitions to be the whole of jammy"
    )


def test_a_file_with_no_cve_definition_is_refused():
    data = feed_fakes.ubuntu_oval([], filler=0)
    assert _refused(data) == "the file holds no CVE definitions"


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"not bzip2 at all", "the file is not valid bzip2"),
        (bz2.compress(b"<oval_definitions>")[:-20], "the file is truncated"),
        (
            bz2.compress(b"<oval_definitions/>") + b"extra",
            "the file has data after the bzip2 stream",
        ),
        (_xml("<html><body/></html>"), "the file is not OVAL definitions"),
        (
            _xml("<oval_definitions><a></oval_definitions>"),
            "the file is not well-formed XML",
        ),
        (
            _xml(
                '<!DOCTYPE x [<!ENTITY e "boom">]>'
                "<oval_definitions>&e;</oval_definitions>"
            ),
            "the file has an unsafe XML construct",
        ),
    ],
    ids=["not-bzip2", "truncated", "trailing", "not-oval", "bad-xml", "dtd"],
)
def test_a_damaged_or_hostile_file_is_refused(data, reason):
    assert _refused(data) == reason


def _two_entries_xml():
    return feed_fakes.ubuntu_xml(
        "jammy",
        [_entry(), _entry(cve="CVE-2099-0002", binaries=["nodejs"])],
        feed_fakes.UBUNTU_FILLER,
        False,
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # A second definition, test, object, state or variable that reuses
        # the ID of the first replaces nothing: the file is refused.
        ("jammy:def:1002", "jammy:def:1001"),
        (
            'id="oval:com.ubuntu.jammy:tst:1002"',
            'id="oval:com.ubuntu.jammy:tst:1001"',
        ),
        (
            'id="oval:com.ubuntu.jammy:obj:1002"',
            'id="oval:com.ubuntu.jammy:obj:1001"',
        ),
        (
            'id="oval:com.ubuntu.jammy:ste:1002"',
            'id="oval:com.ubuntu.jammy:ste:1001"',
        ),
        (
            'id="oval:com.ubuntu.jammy:var:1002"',
            'id="oval:com.ubuntu.jammy:var:1001"',
        ),
    ],
)
def test_a_repeated_item_id_refuses_the_file(old, new):
    text = _two_entries_xml()
    if old.startswith("jammy:def"):
        old, new = f'id="oval:com.ubuntu.{old}"', f'id="oval:com.ubuntu.{new}"'
    assert old in text
    assert _refused(_xml(text.replace(old, new, 1))) == (
        "the file repeats an item ID"
    )


def test_an_item_with_no_id_refuses_the_file():
    text = _two_entries_xml().replace(
        'id="oval:com.ubuntu.jammy:tst:1002" ', "", 1
    )
    assert _refused(_xml(text)) == "an item has no ID"


@pytest.mark.parametrize("negate", ["true", "1"])
def test_a_negated_package_criterion_is_not_read_as_plain(negate):
    text = _two_entries_xml().replace(
        '<criterion test_ref="oval:com.ubuntu.jammy:tst:1002"',
        f'<criterion negate="{negate}"'
        ' test_ref="oval:com.ubuntu.jammy:tst:1002"',
        1,
    )
    data = _xml(text)
    summary = ubuntu.validate(data, _JAMMY)
    assert (summary.package_criteria, summary.refused) == (1, 1)
    assert not _index(data).statements("nodejs", "CVE-2099-0002")


def test_one_huge_text_node_is_refused_before_it_is_held():
    text = _two_entries_xml().replace(
        "<product_name>fake</product_name>",
        "<product_name>" + "x" * 5_000_000 + "</product_name>",
        1,
    )
    assert _refused(_xml(text)) == "the file has one element with too much text"


def test_one_huge_attribute_is_refused_before_it_is_held():
    text = _two_entries_xml().replace(
        "<generator>",
        '<generator note="' + "x" * 5_000_000 + '">',
        1,
    )
    assert "x" * 100 in text
    assert _refused(_xml(text)) == "the file has one element with too much text"


def test_the_quiet_stretch_is_about_events_not_the_whole_file(monkeypatch):
    # The real files' longest stretch is 64 KiB; many small elements pass
    # even when the whole file is far larger than the cap.
    monkeypatch.setattr(ubuntu, "MAX_QUIET_BYTES", 200_000)
    assert ubuntu.validate(feed_fakes.ubuntu_oval(), _JAMMY).definitions > 0


def test_the_unpacked_size_is_capped(monkeypatch):
    monkeypatch.setattr(ubuntu, "MAX_UNPACKED_BYTES", 10_000)
    assert _refused(feed_fakes.ubuntu_oval()) == (
        "the file is too large when unpacked"
    )


def test_the_element_count_is_capped(monkeypatch):
    monkeypatch.setattr(ubuntu, "MAX_ELEMENTS", 1_000)
    assert _refused(feed_fakes.ubuntu_oval()) == (
        "the file has more elements than the limit"
    )


def test_one_item_with_too_many_elements_is_refused(monkeypatch):
    monkeypatch.setattr(ubuntu, "MAX_ITEM_ELEMENTS", 20)
    many = [_entry(binaries=[f"bin{n}" for n in range(30)])]
    assert _refused(feed_fakes.ubuntu_oval(many)) == (
        "an item has more elements than the limit"
    )


def test_the_definitions_and_criteria_are_capped(monkeypatch):
    monkeypatch.setattr(ubuntu, "MAX_DEFINITIONS", 100)
    assert _refused(feed_fakes.ubuntu_oval()) == (
        "the file has more definitions than the limit"
    )
    monkeypatch.setattr(ubuntu, "MAX_DEFINITIONS", 200_000)
    monkeypatch.setattr(ubuntu, "MAX_PACKAGE_CRITERIA", 1)
    two = [_entry(), _entry(cve="CVE-2099-0002")]
    assert _refused(feed_fakes.ubuntu_oval(two)) == (
        "the file has more package criteria than the limit"
    )


def test_no_message_repeats_the_file():
    marker = "host-001.example.test"
    text = feed_fakes.ubuntu_xml("jammy", [_entry()], 10, False).replace(
        'id="oval:com.ubuntu.jammy:obj:1001"', f'id="{marker}"'
    )
    message = _refused(_xml(text))
    assert marker not in message


# --- sync -------------------------------------------------------------------


def test_the_file_is_stored_as_sent_and_counted(tmp_path):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    network = feed_fakes.Fetcher()
    results = feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        fetcher=network,
        amazon_enabled=False,
        debian_enabled=False,
        alpine_enabled=False,
        sleep=lambda _: None,
    )
    (found,) = [r for r in results if r.feed == _JAMMY]
    assert (found.changed, found.record_count) == (True, 1)
    assert found.snapshot.local_path.endswith(".xml.bz2")
    stored = directory / found.snapshot.local_path
    assert stored.read_bytes() == feed_fakes.ubuntu_oval()
    assert stored.stat().st_mode & 0o777 == 0o600
    ubuntu_requests = [
        (u, limit) for u, limit in network.calls if "canonical" in u
    ]
    assert ubuntu_requests == [
        (feed_fakes.ubuntu_url("focal"), ubuntu.MAX_DOWNLOAD_BYTES),
        (feed_fakes.ubuntu_url("jammy"), ubuntu.MAX_DOWNLOAD_BYTES),
        (feed_fakes.ubuntu_url("noble"), ubuntu.MAX_DOWNLOAD_BYTES),
    ]
    (noble,) = [r for r in results if r.feed == _NOBLE]
    assert (noble.changed, noble.record_count) == (True, 1)
    stored = directory / noble.snapshot.local_path
    assert stored.read_bytes() == feed_fakes.ubuntu_oval(codename="noble")
    con.close()


def test_switched_off_nothing_is_requested_and_a_bad_file_is_not_stored(
    tmp_path,
):
    con = db.connect(tmp_path / "vr.duckdb")
    directory = tmp_path / "vr.duckdb.snapshots"
    network = feed_fakes.Fetcher()
    results = feed_service.sync_feeds(
        con,
        directory,
        now=_NOW,
        fetcher=network,
        amazon_enabled=False,
        ubuntu_enabled=False,
        sleep=lambda _: None,
    )
    assert _JAMMY not in {r.feed for r in results}
    assert not [u for u in network.urls if "canonical" in u]
    network.ubuntu["jammy"] = feed_fakes.ubuntu_oval(codename="noble")
    with pytest.raises(feed_service.PartialSyncError) as caught:
        feed_service.sync_feeds(
            con,
            directory,
            now=_NOW,
            fetcher=network,
            amazon_enabled=False,
            sleep=lambda _: None,
        )
    assert str(caught.value) == (
        "ubuntu_jammy: Ubuntu OVAL: the file is not for this release"
    )
    assert not list(directory.rglob("ubuntu_jammy*"))
    con.close()


# --- kernels (V2B-D24 (i)) -------------------------------------------------

_BRANCHES = [
    {
        "source": "linux",
        "series": "5.15.0",
        "flavours": ["generic", "generic-64k"],
        "fix": "5.15.0-53",
    },
    {
        "source": "linux-aws",
        "series": "5.15.0",
        "flavours": ["aws"],
        "fix": "5.15.0-1023",
    },
    {
        "source": "linux-lowlatency",
        "series": "5.15.0",
        "flavours": ["lowlatency"],
        "fix": None,
    },
    {
        "source": "linux-riscv",
        "series": "5.15.0",
        "flavours": ["generic"],
        "fix": None,
    },
    {
        "source": "linux-hwe-5.19",
        "series": "5.19.0",
        "flavours": ["generic"],
        "fix": "5.19.0-40",
    },
]
_KERNEL_NAMES = (
    "linux-image-5.15.0-52-generic",
    "linux-image-5.15.0-52-generic-64k",
    "linux-image-5.15.0-1020-aws",
    "linux-image-5.15.0-52-lowlatency",
    "linux-image-5.19.0-30-generic",
    "linux-image-5.15.0-52-oem",
)


def _kernels(branches=None, **changes):
    entry = {"cve": "CVE-2099-0100", "branches": branches or _BRANCHES}
    entry.update(changes)
    return feed_fakes.ubuntu_oval([_entry()], kernels=[entry])


@pytest.mark.parametrize(
    ("binary", "arch", "expected"),
    [
        (
            "linux-image-5.15.0-52-generic",
            "",
            ("linux:5.15.0:generic", "5.15.0-52"),
        ),
        (
            "linux-modules-extra-5.15.0-1020-aws",
            "amd64",
            ("linux:5.15.0:aws", "5.15.0-1020"),
        ),
        (
            "linux-image-unsigned-6.8.0-40-generic-64k",
            "arm64",
            ("linux:6.8.0:generic-64k", "6.8.0-40"),
        ),
        (
            "linux-image-5.15.0-52-generic",
            "riscv64",
            ("linux:5.15.0:generic:riscv64", "5.15.0-52"),
        ),
        (
            "linux-tools-5.15.0-52-generic",
            "",
            ("linux:5.15.0:generic", "5.15.0-52"),
        ),
        (
            "linux-buildinfo-5.15.0-52-generic",
            "",
            ("linux:5.15.0:generic", "5.15.0-52"),
        ),
        # Not a kernel binary: any other prefix is an unlisted package.
        ("linux-a-a-5.15.0-52-generic", "", None),
        ("linux-source-5.15.0-52-generic", "", None),
        # A debug symbols package has the unlisted flavour `generic-dbgsym`.
        (
            "linux-image-unsigned-5.15.0-52-generic-dbgsym",
            "",
            ("linux:5.15.0:generic-dbgsym", "5.15.0-52"),
        ),
        ("linux-libc-dev", "", None),
        ("linux-headers-5.15.0-52", "", None),
        ("linux-image-generic", "", None),
        ("linux-image-5.15.0-generic", "", None),
        ("expat", "", None),
    ],
)
def test_a_kernel_binary_is_read_from_its_name(binary, arch, expected):
    assert ubuntu.kernel_key(binary, arch) == expected


def test_a_kernel_branch_is_kept_for_each_flavour_it_names():
    found = _index(_kernels(), _KERNEL_NAMES)
    cve = "CVE-2099-0100"
    fix = ubuntu.Statement("5.15.0-53", "jammy")
    assert found.statements("linux:5.15.0:generic", cve) == (fix,)
    assert found.statements("linux:5.15.0:generic-64k", cve) == (fix,)
    assert found.statements("linux:5.15.0:aws", cve) == (
        ubuntu.Statement("5.15.0-1023", "jammy"),
    )
    assert found.statements("linux:5.19.0:generic", cve) == (
        ubuntu.Statement("5.19.0-40", "jammy"),
    )
    # A flavour with no fix listed is a statement with no fix.
    assert found.statements("linux:5.15.0:lowlatency", cve) == (
        ubuntu.Statement(None, "jammy"),
    )
    # The RISC-V kernels share series and flavour with `linux`, so they are
    # kept apart, and never reach an amd64 kernel.
    assert found.statements("linux:5.15.0:generic:riscv64", cve) == (
        ubuntu.Statement(None, "jammy"),
    )
    # A flavour the data does not name is not a statement.
    assert not found.statements("linux:5.15.0:oem", cve)
    assert not found.statements("linux:5.15.0:aws", "CVE-2099-0101")


def test_only_the_kernels_asked_for_are_kept():
    found = _index(_kernels(), ("linux-image-5.15.0-1020-aws",))
    assert found.statements("linux:5.15.0:aws", "CVE-2099-0100")
    assert not found.statements("linux:5.15.0:generic", "CVE-2099-0100")
    assert not _index(_kernels(), ("expat",)).statements(
        "linux:5.15.0:aws", "CVE-2099-0100"
    )


def test_the_summary_counts_the_kernel_criteria_read():
    summary = ubuntu.validate(_kernels(), _JAMMY)
    # Three branches have a fix (two criteria each), two have none (one).
    assert (summary.kernel_criteria, summary.other_criteria) == (8, 0)
    assert summary.package_criteria == 1


_AWS = "linux:5.15.0:aws"
_GENERIC = "linux:5.15.0:generic"
_LOWLATENCY = "linux:5.15.0:lowlatency"


@pytest.mark.parametrize(
    ("old", "new", "lost", "kept"),
    [
        # The AWS pattern is not the shape read (twice over).
        (r"5\.15\.0\-\d+(\-aws)", r"5\.15\.0\-[0-9]+(\-aws)", _AWS, _GENERIC),
        (r"5\.15\.0\-\d+(\-aws)", r"5\.15\.0\-\d+(\-aws.*)", _AWS, _GENERIC),
        # The first running-kernel state (`linux`) is not a pattern match.
        ('operation="pattern match"', 'operation="equals"', _GENERIC, _AWS),
        # AWS's version state: another operation, another datatype, no `0:`.
        (
            'operation="less than">0:5.15.0-1023',
            'operation="greater than">0:5.15.0-1023',
            _AWS,
            _GENERIC,
        ),
        ("0:5.15.0-1023", "5.15.0-1023", _AWS, _GENERIC),
        (
            'datatype="debian_evr_string" operation="less than">0:5.15.0-1023',
            'datatype="string" operation="less than">0:5.15.0-1023',
            _AWS,
            _GENERIC,
        ),
        # The shared ABI variable is not "0:" plus the running kernel's ABI:
        # every branch with a version test is lost, a flavour with none stays.
        (
            "<literal_component>0:",
            "<literal_component>1:",
            _GENERIC,
            _LOWLATENCY,
        ),
        ("[-|\\w]+$", "[-|\\w]*$", _AWS, _LOWLATENCY),
    ],
)
def test_a_kernel_branch_that_cannot_be_read_gives_no_statement(
    old, new, lost, kept
):
    """A damaged branch is skipped, so its flavour reads as not listed."""
    text = bz2.decompress(_kernels()).decode()
    assert old in text
    found = _index(_xml(text.replace(old, new, 1)), _KERNEL_NAMES)
    assert not found.statements(lost, "CVE-2099-0100")
    assert found.statements(kept, "CVE-2099-0100")


@pytest.mark.parametrize("negate", ["true", "1"])
def test_a_negated_kernel_criterion_is_not_read(negate):
    text = bz2.decompress(_kernels()).decode()
    text = text.replace(
        '<criterion test_ref="oval:com.ubuntu.jammy:tst:7001010"',
        f'<criterion negate="{negate}"'
        ' test_ref="oval:com.ubuntu.jammy:tst:7001010"',
        1,
    )
    found = _index(_xml(text), _KERNEL_NAMES)
    assert not found.statements("linux:5.15.0:aws", "CVE-2099-0100")
    assert found.statements("linux:5.15.0:generic", "CVE-2099-0100")


def test_a_repeated_kernel_item_id_refuses_the_file():
    text = bz2.decompress(_kernels()).decode()
    marker = '<unix-def:uname_state id="oval:com.ubuntu.jammy:ste:7001000"'
    start = text.index(marker)
    end = text.index("</unix-def:uname_state>", start) + len(
        "</unix-def:uname_state>"
    )
    text = text[:end] + text[start:end] + text[end:]
    with pytest.raises(errors.FeedFormatError) as caught:
        ubuntu.validate(_xml(text), _JAMMY)
    assert str(caught.value) == "Ubuntu OVAL: the file repeats an item ID"


def test_the_only_flavour_of_a_cve_is_read_from_a_group_with_no_operator():
    """The real file writes a CVE with one flavour as one bare criterion."""
    branch = {
        "source": "linux-aws",
        "series": "5.15.0",
        "flavours": ["aws"],
        "fix": None,
    }
    text = bz2.decompress(_kernels([branch])).decode()
    assert '<criteria operator="OR">' in text
    text = text.replace('<criteria operator="OR">', "<criteria>", 1)
    found = _index(_xml(text), _KERNEL_NAMES)
    assert found.statements("linux:5.15.0:aws", "CVE-2099-0100") == (
        ubuntu.Statement(None, "jammy"),
    )
    assert ubuntu.validate(_xml(text), _JAMMY).kernel_criteria == 1
