"""The Amazon Linux advisories feed (V2B-D5 and V2B-D12).

Every file here is built in the test: synthetic advisories (`CVE-2099-*`,
`ALAS2-2099-*`) in the shape of Amazon's `updateinfo.xml.gz`. Nothing is a
copy of Amazon's data.
"""

import datetime
import gzip
import hashlib
import time
import tracemalloc

import feed_fakes
import pytest
from typer import testing

from patchtrain import cli
from patchtrain.domain import enums
from patchtrain.feeds import amazon
from patchtrain.feeds import errors as feed_errors
from patchtrain.services import errors as service_errors
from patchtrain.services import feeds as feed_service
from patchtrain.store import db

_AL2 = enums.FeedName.AMAZON_AL2
_AL2023 = enums.FeedName.AMAZON_AL2023
_T1 = datetime.datetime(2099, 1, 3, 8, 0, 0, tzinfo=datetime.timezone.utc)
_T2 = _T1 + datetime.timedelta(days=1)
_BASE = "https://cdn.amazonlinux.com/2/core/2.0/x86_64/" + "a" * 64
_BASE_2023 = (
    "https://cdn.amazonlinux.com/al2023/core/guids/" + "b" * 64 + "/x86_64"
)
_RUNNER = testing.CliRunner()
_SHORT = {_AL2: "amazon-linux-2", _AL2023: "amazon-linux-2023"}
_PREFIX = {_AL2: "ALAS2", _AL2023: "ALAS2023"}


def _update(
    feed=_AL2,
    number=1,
    severity="important",
    cves=("CVE-2099-60001",),
    packages=(("openssl", "0", "1.0.2k", "1.amzn2", "x86_64"),),
    issued="2099-01-01 08:00:00",
    advisory_id=None,
    short=None,
):
    ident = advisory_id or f"{_PREFIX[feed]}-2099-{number}"
    refs = "".join(
        f'<reference href="http://cve.example.test/{c}" id="{c}" title=""'
        ' type="cve"/>'
        for c in cves
    )
    pkgs = "".join(
        f'<package name="{n}" version="{v}" release="{r}" epoch="{e}"'
        f' arch="{a}"><filename>Packages/{n}.rpm</filename></package>'
        for n, e, v, r, a in packages
    )
    return (
        f'<update status="final" type="security"><id>{ident}</id>'
        f"<title>synthetic</title>"
        f'<issued date="{issued}"/><severity>{severity}</severity>'
        f"<description>synthetic</description>"
        f"<references>{refs}</references><pkglist>"
        f'<collection short="{short or _SHORT[feed]}"><name>x</name>{pkgs}'
        "</collection></pkglist></update>"
    )


def _xml(*updates, root="updates"):
    return (
        '<?xml version="1.0" ?>\n'
        + f"<{root}>"
        + "".join(updates)
        + f"</{root}>"
    ).encode()


def _gz(*updates, **kwargs):
    return gzip.compress(_xml(*updates, **kwargs), mtime=0)


def _repomd(
    content, href="repodata/updateinfo.xml.gz", kind="sha256", digest=None
):
    if digest is None:
        digest = hashlib.sha256(content).hexdigest()
    return (
        '<repomd xmlns="http://linux.duke.edu/metadata/repo">'
        '<data type="primary"><checksum type="sha256">'
        + "0" * 64
        + "</checksum>"
        '<location href="repodata/primary.xml.gz"/><size>1</size></data>'
        f'<data type="updateinfo"><checksum type="{kind}">{digest}</checksum>'
        f'<location href="{href}"/><size>{len(content)}</size></data></repomd>'
    ).encode()


def _repository(feed, content, **repomd):
    """The three answers for one release, keyed by URL."""
    base = _BASE if feed == _AL2 else _BASE_2023
    return {
        amazon.MIRROR_LISTS[feed]: (base + "/\n").encode(),
        f"{base}/repodata/repomd.xml": _repomd(content, **repomd),
        f"{base}/repodata/updateinfo.xml.gz": content,
    }


class _Network(feed_fakes.Fetcher):
    """The shared fake network, plus the Amazon repositories."""

    def __init__(self, **contents):
        super().__init__()
        for feed, content in contents.items():
            self.overrides.update(_repository(feed, content))


def _both():
    return _Network(
        **{
            _AL2.name: _gz(_update(_AL2, 1, cves=("CVE-2099-60001",))),
            _AL2023.name: _gz(_update(_AL2023, 2, cves=("CVE-2099-60002",))),
        }
    )


def _fix_network(network, al2, al2023):
    network.overrides.update(_repository(_AL2, al2))
    network.overrides.update(_repository(_AL2023, al2023))
    return network


def _network(al2=None, al2023=None):
    network = feed_fakes.Fetcher()
    return _fix_network(
        network,
        al2 if al2 is not None else _gz(_update(_AL2)),
        al2023 if al2023 is not None else _gz(_update(_AL2023, 2)),
    )


# --- the mirror list ---------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        _BASE + "/\n",
        _BASE + "\n",
        "\n\n  " + _BASE + "/  \nhttps://cdn.amazonlinux.com/other/\n",
        _BASE + "/\r\n",
    ],
)
def test_the_base_address_is_the_first_line(text):
    assert amazon.base_address(text.encode()) == _BASE


@pytest.mark.parametrize(
    "text",
    [
        b"",
        b"\n \n",
        b"http://cdn.amazonlinux.com/2/core/",
        b"https://evil.example.test/2/core/",
        b"https://cdn.amazonlinux.com.evil.example.test/2/",
        b"https://cdn.amazonlinux.com:8443/2/core/",
        b"https://user@cdn.amazonlinux.com/2/core/",
        b"https://cdn.amazonlinux.com/2/core/?x=1",
        b"https://cdn.amazonlinux.com/2/core/#x",
        b"https://cdn.amazonlinux.com/2/../core/",
        b"https://cdn.amazonlinux.com/2/co re/",
        b"https://cdn.amazonlinux.com/",
        b"https://cdn.amazonlinux.com",
        b"ftp://cdn.amazonlinux.com/2/core/",
        b"\xff\xfe\x00",
        b"<html>blocked</html>",
    ],
)
def test_a_mirror_list_that_is_not_amazons_is_refused(text):
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        amazon.base_address(text)
    assert str(caught.value) in {
        "Amazon Linux: the mirror list does not name Amazon's repository",
        "Amazon Linux: the mirror list is not text",
    }


# --- repomd.xml --------------------------------------------------------------


def test_the_location_is_read_from_repomd():
    content = b"abc"
    found = amazon.updateinfo_location(_repomd(content))
    assert found == amazon.Location(
        "repodata/updateinfo.xml.gz", hashlib.sha256(content).hexdigest(), 3
    )


def test_a_hashed_file_name_is_allowed():
    name = "repodata/" + "c" * 64 + "-updateinfo.xml.gz"
    assert amazon.updateinfo_location(_repomd(b"x", href=name)).href == name


@pytest.mark.parametrize(
    "changes",
    [
        {"href": "../updateinfo.xml.gz"},
        {"href": "repodata/../x.xml.gz"},
        {"href": "https://evil.example.test/updateinfo.xml.gz"},
        {"href": "/etc/updateinfo.xml.gz"},
        {"href": "repodata/up date.xml.gz"},
        {"href": "repodata/updateinfo.xml"},
        {"href": "repodata/" + "a" * 200 + ".xml.gz"},
        {"kind": "md5"},
        {"digest": "A" * 64},
        {"digest": "a" * 63},
        {"digest": ""},
    ],
)
def test_an_unusable_updateinfo_entry_is_refused(changes):
    with pytest.raises(
        feed_errors.FeedFormatError, match="unusable updateinfo"
    ):
        amazon.updateinfo_location(_repomd(b"x", **changes))


def test_repomd_without_an_updateinfo_entry_is_refused():
    text = (
        b'<repomd xmlns="http://linux.duke.edu/metadata/repo"><data'
        b' type="primary"/></repomd>'
    )
    with pytest.raises(feed_errors.FeedFormatError, match="no updateinfo"):
        amazon.updateinfo_location(text)


def test_a_declared_size_over_the_limit_is_refused(monkeypatch):
    monkeypatch.setattr(amazon, "MAX_COMPRESSED_BYTES", 2)
    with pytest.raises(
        feed_errors.FeedFormatError, match="larger than the limit"
    ):
        amazon.updateinfo_location(_repomd(b"abc"))


@pytest.mark.parametrize(
    "text",
    [
        b"not xml",
        b"",
        b'<!DOCTYPE r [<!ENTITY a "x">]><repomd>&a;</repomd>',
        b'<!DOCTYPE r SYSTEM "http://evil.example.test/x.dtd"><r/>',
    ],
)
def test_bad_or_unsafe_repomd_is_refused(text):
    with pytest.raises(feed_errors.FeedFormatError):
        amazon.updateinfo_location(text)


# --- downloading -------------------------------------------------------------


def test_download_asks_for_three_files_and_nothing_else():
    content = _gz(_update())
    network = feed_fakes.Fetcher()
    network.overrides.update(_repository(_AL2, content))
    assert amazon.download(network, _AL2) == content
    assert network.calls == [
        (amazon.MIRROR_LISTS[_AL2], amazon.MAX_MIRROR_LIST_BYTES),
        (f"{_BASE}/repodata/repomd.xml", amazon.MAX_REPOMD_BYTES),
        (f"{_BASE}/repodata/updateinfo.xml.gz", amazon.MAX_COMPRESSED_BYTES),
    ]


def test_each_release_has_its_own_mirror_list():
    assert amazon.MIRROR_LISTS[_AL2] == (
        "https://cdn.amazonlinux.com/2/core/latest/x86_64/mirror.list"
    )
    assert amazon.MIRROR_LISTS[_AL2023] == (
        "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/"
        "mirror.list"
    )


def test_a_download_that_does_not_match_its_checksum_is_refused():
    network = feed_fakes.Fetcher()
    network.overrides.update(_repository(_AL2, _gz(_update())))
    network.overrides[f"{_BASE}/repodata/updateinfo.xml.gz"] = _gz(
        _update(number=9)
    )
    with pytest.raises(feed_errors.FeedFormatError, match="does not match its"):
        amazon.download(network, _AL2)


def test_a_mirror_list_pointing_elsewhere_stops_before_any_other_request():
    network = feed_fakes.Fetcher()
    network.overrides[amazon.MIRROR_LISTS[_AL2]] = (
        b"https://evil.example.test/x/"
    )
    with pytest.raises(feed_errors.FeedFormatError):
        amazon.download(network, _AL2)
    assert network.urls == [amazon.MIRROR_LISTS[_AL2]]


def test_a_failed_request_is_a_feed_error():
    network = feed_fakes.Fetcher()
    network.overrides[amazon.MIRROR_LISTS[_AL2]] = feed_errors.FetchError(
        "request failed: TimeoutError"
    )
    with pytest.raises(feed_errors.FetchError):
        amazon.download(network, _AL2)


# --- parsing -----------------------------------------------------------------


def test_exact_values():
    data = _gz(
        _update(
            _AL2,
            1,
            severity="Critical",
            cves=("CVE-2099-60002", "CVE-2099-60001"),
            packages=(
                ("kernel", "0", "4.9.76", "38.amzn2", "x86_64"),
                ("kernel", "0", "4.9.76", "38.amzn2", "aarch64"),
                ("kernel-headers", "2", "4.9.76", "38.amzn2", "noarch"),
            ),
            issued="2099-02-03 04:05:06",
        )
    )
    result = amazon.parse(data, _AL2)
    assert (result.feed, result.advisories, result.without_cve) == (
        _AL2,
        1,
        0,
    )
    assert result.cve_count == 2
    fixes = result.fixes("CVE-2099-60001", "kernel")
    assert [(f.advisory_id, f.severity, f.issued) for f in fixes] == [
        ("ALAS2-2099-1", "critical", datetime.date(2099, 2, 3))
    ] * 2
    assert [f.package.arch for f in fixes] == ["x86_64", "aarch64"]
    assert fixes[0].package == amazon.Package(
        "kernel", "0", "4.9.76", "38.amzn2", "x86_64"
    )
    assert fixes[0].package.evr == "0:4.9.76-38.amzn2"
    headers = result.fixes("CVE-2099-60002", "kernel-headers")
    assert headers[0].package.evr == "2:4.9.76-38.amzn2"


def test_matching_is_by_cve_and_package_not_advisory_id():
    result = amazon.parse(
        _gz(
            _update(_AL2023, 581, cves=("CVE-2099-60001",)),
            _update(
                _AL2023,
                582,
                advisory_id="ALAS2023-2099-9",
                cves=("CVE-2099-60001",),
            ),
        ),
        _AL2023,
    )
    ids = [f.advisory_id for f in result.fixes("CVE-2099-60001", "openssl")]
    assert ids == ["ALAS2023-2099-581", "ALAS2023-2099-9"]
    assert result.fixes("CVE-2099-60001", "other") == ()
    assert result.fixes("CVE-2099-99999", "openssl") == ()
    assert result.fixes("ALAS2023-2099-581", "openssl") == ()


def test_the_older_id_form_is_accepted():
    result = amazon.parse(_gz(_update(_AL2, advisory_id="ALAS-2099-581")), _AL2)
    assert result.advisories == 1


def test_an_advisory_without_a_cve_is_counted_not_indexed():
    result = amazon.parse(
        _gz(_update(cves=()), _update(number=2, cves=("CVE-2099-60001",))),
        _AL2,
    )
    assert (result.advisories, result.without_cve, result.cve_count) == (
        2,
        1,
        1,
    )


def test_references_that_are_not_cves_are_ignored():
    data = _gz(_update(cves=("CVE-2099-60001", "cve-2099-60003", "NOT-A-CVE")))
    result = amazon.parse(data, _AL2)
    assert result.cve_count == 2
    assert result.fixes("CVE-2099-60003", "openssl")
    assert result.fixes("NOT-A-CVE", "openssl") == ()


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        ("low", "low"),
        ("Medium", "medium"),
        ("IMPORTANT", "important"),
        ("critical", "critical"),
        ("extreme", None),
        ("", None),
    ],
)
def test_severity_is_one_of_four_words_or_none(severity, expected):
    result = amazon.parse(_gz(_update(severity=severity)), _AL2)
    assert result.fixes("CVE-2099-60001", "openssl")[0].severity == expected


@pytest.mark.parametrize("issued", ["", "not a date", "2099-13-45 00:00:00"])
def test_an_unreadable_date_is_none(issued):
    result = amazon.parse(_gz(_update(issued=issued)), _AL2)
    assert result.fixes("CVE-2099-60001", "openssl")[0].issued is None


def test_an_empty_epoch_is_zero():
    update = _update(packages=(("openssl", "", "1.0", "1", "x86_64"),))
    result = amazon.parse(_gz(update), _AL2)
    assert result.fixes("CVE-2099-60001", "openssl")[0].package.epoch == "0"


@pytest.mark.parametrize(
    "package",
    [
        ("", "0", "1.0", "1", "x86_64"),
        ("open ssl", "0", "1.0", "1", "x86_64"),
        ("openssl", "x", "1.0", "1", "x86_64"),
        ("openssl", "0", "", "1", "x86_64"),
        ("openssl", "0", "1.0", "", "x86_64"),
        ("openssl", "0", "1.0", "1", ""),
        ("o" * 200, "0", "1.0", "1", "x86_64"),
        ("openssl", "0", "1.0;rm", "1", "x86_64"),
    ],
)
def test_an_unusable_package_refuses_the_file(package):
    with pytest.raises(feed_errors.FeedFormatError, match="unusable package"):
        amazon.parse(_gz(_update(packages=(package,))), _AL2)


@pytest.mark.parametrize(
    "advisory_id",
    [
        "",
        "x",
        "ALAS2-99-1",
        "ALAS2-2099-",
        "alas2-2099-1",
        "ALAS2-2099-1; x",
        "ALAS2-2099-1234567",
    ],
)
def test_an_unusable_advisory_id_refuses_the_file(advisory_id):
    update = _update().replace(
        "<id>ALAS2-2099-1</id>", f"<id>{advisory_id}</id>"
    )
    with pytest.raises(feed_errors.FeedFormatError, match="unusable ID"):
        amazon.parse(gzip.compress(_xml(update)), _AL2)


def test_the_file_must_be_for_the_release_asked_for():
    for feed, other in ((_AL2, _AL2023), (_AL2023, _AL2)):
        with pytest.raises(
            feed_errors.FeedFormatError, match="not for this release"
        ):
            amazon.parse(_gz(_update(feed)), other)


def test_a_file_with_no_advisories_is_refused():
    with pytest.raises(feed_errors.FeedFormatError, match="no advisories"):
        amazon.parse(_gz(), _AL2)


def test_the_wrong_root_is_refused():
    with pytest.raises(
        feed_errors.FeedFormatError, match="not an advisories file"
    ):
        amazon.parse(_gz(root="html"), _AL2)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"plain text",
        b"\x1f\x8b\x08\x00garbage",
        gzip.compress(b"not xml at all"),
        gzip.compress(b"<updates><update>"),
        gzip.compress(_xml(_update()))[:-12],
    ],
)
def test_damaged_files_are_refused(data):
    with pytest.raises(feed_errors.FeedFormatError):
        amazon.parse(data, _AL2)


@pytest.mark.parametrize(
    "text",
    [
        b'<!DOCTYPE updates [<!ENTITY a "x">]><updates>&a;</updates>',
        b'<!DOCTYPE updates [<!ENTITY a SYSTEM "file:///etc/passwd">]>'
        b"<updates>&a;</updates>",
        b'<!DOCTYPE updates SYSTEM "http://evil.example.test/x.dtd"><updates/>',
    ],
)
def test_entities_and_doctypes_are_refused(text):
    with pytest.raises(feed_errors.FeedFormatError, match="unsafe XML"):
        amazon.parse(gzip.compress(text), _AL2)


def test_a_file_that_unpacks_too_large_is_refused(monkeypatch):
    monkeypatch.setattr(amazon, "MAX_UNPACKED_BYTES", 1000)
    bomb = gzip.compress(b"<updates>" + b" " * 100_000 + b"</updates>")
    with pytest.raises(
        feed_errors.FeedFormatError, match="too large when unpacked"
    ):
        amazon.parse(bomb, _AL2)


def _peak_megabytes(call):
    """Runs `call` and returns the most memory it held, in megabytes."""
    tracemalloc.start()
    try:
        call()
    except feed_errors.FeedFormatError:
        pass
    finally:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    return peak / 1_000_000


def test_a_file_of_junk_elements_is_refused_quickly_in_bounded_memory():
    junk = b'<a b="c"/>' * (amazon.MAX_ELEMENTS + 1)
    data = gzip.compress(b"<updates>" + junk + b"</updates>")
    started = time.monotonic()
    with pytest.raises(feed_errors.FeedFormatError, match="more elements"):
        amazon.parse(data, _AL2)
    assert time.monotonic() - started < 10
    assert _peak_megabytes(lambda: amazon.parse(data, _AL2)) < 150


def test_many_top_level_elements_below_the_cap_are_released_as_they_end():
    junk = b'<a b="c"/>' * (amazon.MAX_ELEMENTS - 5000)
    update = _update().encode()
    data = gzip.compress(b"<updates>" + junk + update + b"</updates>")
    result = amazon.parse(data, _AL2)
    assert result.advisories == 1
    assert _peak_megabytes(lambda: amazon.parse(data, _AL2)) < 60


def test_deeply_nested_junk_is_refused_by_the_element_cap(monkeypatch):
    monkeypatch.setattr(amazon, "MAX_ELEMENTS", 1000)
    data = gzip.compress(
        b"<updates>" + b"<a>" * 2000 + b"</a>" * 2000 + b"</updates>"
    )
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        amazon.parse(data, _AL2)
    # The message names the cap and the remedy.
    assert str(caught.value) == (
        "Amazon Linux: the file has more elements than the limit (1,000); if"
        " Amazon's data has grown past it, a newer Patchtrain raises the limit"
    )


def test_the_caps_keep_about_three_times_the_real_files():
    # Re-read 2026-12-06: the larger real file has about 162,000
    # elements, 2,647 advisories, 57,230 packages and 22.7 MB unpacked.
    assert amazon.MAX_ELEMENTS >= 3 * 162_000
    assert amazon.MAX_ADVISORIES >= 3 * 2_647
    assert amazon.MAX_PACKAGES >= 3 * 57_230
    assert amazon.MAX_UNPACKED_BYTES >= 2.5 * 22_700_000


def test_the_unpack_cap_is_three_times_the_real_file():
    assert amazon.MAX_UNPACKED_BYTES == 64 * 1024 * 1024


def test_data_after_the_gzip_stream_is_refused():
    good = _gz(_update())
    for tail in (b"junk", gzip.compress(b"<more/>")):
        with pytest.raises(feed_errors.FeedFormatError, match="after the gzip"):
            amazon.parse(good + tail, _AL2)
    assert amazon.parse(good, _AL2).advisories == 1


def test_the_host_is_lower_cased_in_the_address():
    text = b"https://CDN.AMAZONLINUX.COM/2/core/x/\n"
    assert amazon.base_address(text) == "https://cdn.amazonlinux.com/2/core/x"


def test_a_cve_id_with_a_trailing_newline_is_not_a_cve():
    update = _update(cves=("CVE-2099-60001\n",))
    result = amazon.parse(_gz(update), _AL2)
    assert (result.cve_count, result.without_cve) == (0, 1)


def test_the_advisory_and_package_limits(monkeypatch):
    monkeypatch.setattr(amazon, "MAX_ADVISORIES", 1)
    with pytest.raises(feed_errors.FeedFormatError, match="more advisories"):
        amazon.parse(_gz(_update(), _update(number=2)), _AL2)
    monkeypatch.setattr(amazon, "MAX_ADVISORIES", 10)
    monkeypatch.setattr(amazon, "MAX_PACKAGES", 1)
    two = (
        ("a", "0", "1", "1", "x86_64"),
        ("b", "0", "1", "1", "x86_64"),
    )
    with pytest.raises(feed_errors.FeedFormatError, match="more packages"):
        amazon.parse(_gz(_update(packages=two)), _AL2)


def test_messages_never_echo_the_file():
    marker = "SECRET-MARKER-7"
    bad = [
        _gz(_update(advisory_id=marker)),
        _gz(_update(packages=((marker + " x", "0", "1", "1", "x86_64"),))),
        _gz(_update(short=marker)),
    ]
    for data in bad:
        with pytest.raises(feed_errors.FeedFormatError) as caught:
            amazon.parse(data, _AL2)
        assert marker not in str(caught.value)
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        amazon.base_address(f"https://{marker}.example.test/".encode())
    assert marker not in str(caught.value)


# --- the sync service --------------------------------------------------------


@pytest.fixture(name="con")
def _con(tmp_path):
    connection = db.connect(tmp_path / "vr.duckdb")
    yield connection
    connection.close()


@pytest.fixture(name="directory")
def _directory(tmp_path):
    return tmp_path / "vr.duckdb.snapshots"


def _sync(con, directory, network, now=_T1, **kwargs):
    # Debian and Alpine have their own tests; here they would only move the
    # Amazon results away from the end of the list.
    kwargs.setdefault("debian_enabled", False)
    kwargs.setdefault("alpine_enabled", False)
    kwargs.setdefault("ubuntu_enabled", False)
    return feed_service.sync_feeds(
        con, directory, now=now, fetcher=network, **kwargs
    )


def _amazon_urls(network):
    return [u for u in network.urls if "amazonlinux" in u]


def test_amazon_is_downloaded_by_default(con, directory):
    network = _network()
    results = _sync(con, directory, network)
    assert len(_amazon_urls(network)) == 6
    assert [r.feed for r in results][-2:] == [_AL2, _AL2023]
    assert set(feed_service.load_amazon(con, directory)) == {_AL2, _AL2023}


def test_switched_off_nothing_is_requested_from_amazon(con, directory):
    network = _network()
    results = _sync(con, directory, network, amazon_enabled=False)
    assert _amazon_urls(network) == []
    assert [r.feed for r in results] == [
        enums.FeedName.CISA_KEV,
        enums.FeedName.FIRST_EPSS,
        enums.FeedName.ENDOFLIFE,
        enums.FeedName.ENDOFLIFE_NODEJS,
        enums.FeedName.ENDOFLIFE_JAVA_TEMURIN,
        enums.FeedName.ENDOFLIFE_JAVA_CORRETTO,
        enums.FeedName.ENDOFLIFE_JAVA_REDHAT,
        enums.FeedName.ENDOFLIFE_JAVA_ORACLE,
        enums.FeedName.ENDOFLIFE_DEBIAN,
        enums.FeedName.ENDOFLIFE_UBUNTU,
        enums.FeedName.ENDOFLIFE_ALPINE,
        enums.FeedName.REDHAT_CSAF,
    ]
    assert not feed_service.load_amazon(con, directory)


def test_the_flag_stores_one_snapshot_per_release(con, directory):
    network = _network(
        _gz(_update(_AL2, 1, cves=("CVE-2099-60001", "CVE-2099-60002"))),
        _gz(_update(_AL2023, 2, cves=("CVE-2099-60003",))),
    )
    results = _sync(con, directory, network, amazon_enabled=True)
    by_feed = {r.feed: r for r in results}
    assert list(by_feed)[-2:] == [_AL2, _AL2023]
    assert (by_feed[_AL2].changed, by_feed[_AL2].record_count) == (True, 2)
    assert (by_feed[_AL2023].changed, by_feed[_AL2023].record_count) == (
        True,
        1,
    )
    assert by_feed[_AL2].snapshot.local_path.endswith(".xml.gz")
    assert len(_amazon_urls(network)) == 6


def test_a_second_sync_of_the_same_data_is_unchanged(con, directory):
    network = _network()
    _sync(con, directory, network, amazon_enabled=True)
    again = _sync(con, directory, network, now=_T2, amazon_enabled=True)
    assert [r.changed for r in again if r.feed in (_AL2, _AL2023)] == [
        False,
        False,
    ]


def test_new_data_is_a_new_snapshot(con, directory):
    _sync(con, directory, _network(), amazon_enabled=True)
    changed = _network(_gz(_update(_AL2, 5)), None)
    results = _sync(con, directory, changed, now=_T2, amazon_enabled=True)
    by_feed = {r.feed: r for r in results}
    assert (by_feed[_AL2].changed, by_feed[_AL2023].changed) == (True, False)


def test_offline_reports_stored_snapshots_without_a_request(con, directory):
    _sync(con, directory, _network(), amazon_enabled=True)
    quiet = _network()
    results = _sync(
        con, directory, quiet, now=_T2, offline=True, amazon_enabled=True
    )
    assert not quiet.calls
    assert [(r.feed, r.changed) for r in results][-2:] == [
        (_AL2, False),
        (_AL2023, False),
    ]


def test_a_database_without_amazon_snapshots_syncs_offline(con, directory):
    _sync(con, directory, _network(), amazon_enabled=False)
    results = _sync(con, directory, feed_fakes.Fetcher(), now=_T2, offline=True)
    assert _AL2 not in [r.feed for r in results]


def test_switched_off_the_stored_snapshots_are_kept(con, directory):
    _sync(con, directory, _network(), amazon_enabled=True)
    network = feed_fakes.Fetcher()
    results = _sync(con, directory, network, now=_T2, amazon_enabled=False)
    assert _amazon_urls(network) == []
    assert _AL2 in [r.feed for r in results]


def test_a_failed_second_release_keeps_the_first_and_says_which(con, directory):
    network = _network()
    network.overrides[amazon.MIRROR_LISTS[_AL2023]] = feed_errors.FetchError(
        "request failed: TimeoutError"
    )
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(con, directory, network, amazon_enabled=True)
    assert str(caught.value) == "amazon_al2023: request failed: TimeoutError"
    assert [r.feed for r in caught.value.results][-2:] == [
        enums.FeedName.REDHAT_CSAF,
        _AL2,
    ]
    assert set(feed_service.load_amazon(con, directory)) == {_AL2}


def test_a_file_for_the_wrong_release_is_not_stored(con, directory):
    network = _network(al2=_gz(_update(_AL2023)))
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(con, directory, network, amazon_enabled=True)
    assert (
        str(caught.value)
        == "amazon_al2: Amazon Linux: the file is not for this release"
    )
    assert not feed_service.load_amazon(con, directory)


def test_a_stored_file_that_changed_on_disk_is_refused(con, directory):
    results = _sync(con, directory, _network(), amazon_enabled=True)
    stored = directory / results[-2].snapshot.local_path
    stored.write_bytes(b"tampered")
    with pytest.raises(service_errors.UserError):
        feed_service.load_amazon(con, directory)


def test_load_amazon_returns_each_release_with_its_snapshot(con, directory):
    _sync(con, directory, _network(), amazon_enabled=True)
    loaded = feed_service.load_amazon(con, directory)
    assert set(loaded) == {_AL2, _AL2023}
    snapshot, advisories = loaded[_AL2]
    assert snapshot.feed_name == _AL2
    assert advisories.fixes("CVE-2099-60001", "openssl")[0].advisory_id == (
        "ALAS2-2099-1"
    )


# --- the command -------------------------------------------------------------


def test_the_command_downloads_by_default_and_says_what_it_sends(
    tmp_path, monkeypatch
):
    network = _network()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    database = str(tmp_path / "t.duckdb")
    run = _RUNNER.invoke(cli.app, ["--db", database, "sync-feeds"])
    assert run.exit_code == 0
    assert (
        "Downloading Amazon Linux advisories (AL2 and AL2023). No package or"
        " CVE of yours is sent."
    ) in run.output
    assert "amazon_al2: amazon_al2-" in run.output
    assert "1 records, changed" in run.output.split("amazon_al2:")[1]
    assert "amazon_al2023: amazon_al2023-" in run.output


@pytest.mark.parametrize(
    ("arguments", "env"),
    [
        (["--no-amazon-linux"], {}),
        ([], {"PATCHTRAIN_AMAZON_LINUX": "0"}),
        ([], {"PATCHTRAIN_AMAZON_LINUX": "false"}),
    ],
)
def test_it_can_be_switched_off(tmp_path, monkeypatch, arguments, env):
    network = _network()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    run = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "sync-feeds", *arguments],
        env=env,
    )
    assert run.exit_code == 0
    assert _amazon_urls(network) == []
    assert "amazon" not in run.output.lower()


def test_offline_requests_nothing_and_prints_no_notice(tmp_path, monkeypatch):
    network = _network()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    database = str(tmp_path / "t.duckdb")
    _RUNNER.invoke(cli.app, ["--db", database, "sync-feeds"])
    network.calls.clear()
    run = _RUNNER.invoke(cli.app, ["--db", database, "sync-feeds", "--offline"])
    assert run.exit_code == 0
    assert not network.calls
    assert "Downloading Amazon Linux" not in run.output


def test_a_failure_is_reported_after_the_feeds_that_were_stored(
    tmp_path, monkeypatch
):
    network = _network()
    network.overrides[amazon.MIRROR_LISTS[_AL2023]] = (
        b"http://evil.example.test/"
    )
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: network)
    run = _RUNNER.invoke(
        cli.app,
        ["--db", str(tmp_path / "t.duckdb"), "sync-feeds"],
    )
    assert run.exit_code == 1
    assert "amazon_al2: amazon_al2-" in run.output
    assert (
        "amazon_al2023: Amazon Linux: the mirror list does not name Amazon's"
        " repository"
    ) in run.output
