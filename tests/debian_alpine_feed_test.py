"""Debian Security Tracker and Alpine SecDB feeds (V2B-D17).

Both are untrusted bulk files at fixed public addresses, the same for every
user. Synthetic data only.
"""

import datetime
import gzip
import json

import feed_fakes
import pytest

from patchtrain.domain import enums
from patchtrain.feeds import alpine
from patchtrain.feeds import debian
from patchtrain.feeds import errors as feed_errors
from patchtrain.feeds import http
from patchtrain.services import errors as service_errors
from patchtrain.services import feeds as feed_service
from patchtrain.services import ingest as ingest_service
from patchtrain.store import db

_UTC = datetime.timezone.utc
_T1 = datetime.datetime(2099, 1, 15, tzinfo=_UTC)
_T2 = datetime.datetime(2099, 1, 16, tzinfo=_UTC)
_DEBIAN = enums.FeedName.DEBIAN_TRACKER
_ALPINE = enums.FeedName.ALPINE_SECDB
_MARKER = "SECRET-MARKER-9"


# --- the Debian file ---------------------------------------------------------


def test_the_default_file_reads_cves_only_and_its_releases():
    summary = debian.validate(feed_fakes.debian_tracker())
    assert summary == debian.Summary(
        packages=1 + feed_fakes.DEBIAN_FILLER,
        refused=0,
        cves=1,
        releases=frozenset({"bookworm", "trixie"}),
    )


def test_gzip_and_plain_give_the_same_result_and_store_the_same_bytes():
    plain = feed_fakes.debian_tracker()
    packed = gzip.compress(plain, mtime=123)
    assert debian.validate(packed) == debian.validate(plain)
    assert debian.normalise(packed) == debian.normalise(plain)
    assert gzip.decompress(debian.normalise(plain)) == plain


def test_the_index_keeps_only_the_named_packages():
    entries = {
        "expat": {"CVE-2099-0001": {"bookworm": {"status": "open"}}},
        "openssl": {
            "CVE-2099-0002": {
                "bookworm": {
                    "status": "resolved",
                    "fixed_version": "3.0.13-1~deb12u1",
                    "urgency": "high",
                }
            }
        },
    }
    tracker = debian.index(feed_fakes.debian_tracker(entries), ["openssl"])
    assert tracker.releases == frozenset({"bookworm"})
    assert tracker.status("openssl", "CVE-2099-0002", "bookworm") == (
        debian.Status("resolved", "3.0.13-1~deb12u1", "high")
    )
    assert tracker.status("expat", "CVE-2099-0001", "bookworm") is None
    assert tracker.status("openssl", "CVE-2099-0002", "trixie") is None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "the file is not a JSON object"),
        (b"[]", "the file is not a JSON object"),
        (b"{}", "the file holds no packages"),
        (b'{"a": {}', "the file is not valid JSON"),
        (b'{"a": {}} x', "the file has data after the JSON object"),
        (b'{"a": {}, "a": {}}', "the file names a package twice"),
        # "é" and "è" are both read as DEL, so the names
        # meet; the message says why rather than "twice".
        (
            '{"aé": {}, "aè": {}}'.encode(),
            "the file has two package names that differ only in non-ASCII"
            " characters",
        ),
        (b'{"a": NaN}', "the file is not valid JSON"),
        (b"\xff\xfe", "the file is not UTF-8 text"),
        # A gzip header naming an unknown compression method.
        (b"\x1f\x8b\x07\x00" + b"\x00" * 12, "the file is not valid gzip"),
        (gzip.compress(b'{"a": {}}')[:-6], "the file is truncated"),
        (
            gzip.compress(b'{"a": {}}') + b"x",
            "the file has data after the" " gzip stream",
        ),
    ],
)
def test_a_broken_file_is_refused_with_a_named_reason(data, message):
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.validate(data)
    assert str(caught.value) == f"Debian tracker: {message}"


def test_deep_nesting_never_crashes_and_never_becomes_data():
    # Whether the JSON decoder's own recursion guard fires depends on the
    # platform's stack, so either outcome is accepted: the file is refused,
    # or the package is counted as unusable. Neither keeps anything.
    # The deep package sits in a full-size file, so the floor (V2B-D20)
    # does not decide the outcome on a platform that parses it.
    deep = _with_raw_package(b"[" * 100_000 + b"]" * 100_000)
    try:
        summary = debian.validate(deep)
    except feed_errors.FeedFormatError as error:
        assert str(error) == "Debian tracker: the file is not valid JSON"
    else:
        assert (summary.packages, summary.refused, summary.cves) == (
            2 + feed_fakes.DEBIAN_FILLER,
            1,
            1,
        )


def test_a_file_larger_than_the_limit_is_refused(monkeypatch):
    monkeypatch.setattr(debian, "MAX_UNPACKED_BYTES", 100)
    big = feed_fakes.debian_tracker() + b" " * 200
    for data in (big, gzip.compress(big)):
        with pytest.raises(feed_errors.FeedFormatError, match="larger|large"):
            debian.validate(data)


def test_too_many_packages_or_entries_are_refused(monkeypatch):
    monkeypatch.setattr(debian, "MAX_PACKAGES", 1)
    two = {
        "a": {"CVE-2099-0001": {"bookworm": {"status": "open"}}},
        "b": {"CVE-2099-0001": {"bookworm": {"status": "open"}}},
    }
    with pytest.raises(feed_errors.FeedFormatError, match="more packages"):
        debian.validate(feed_fakes.debian_tracker(two))
    monkeypatch.setattr(debian, "MAX_PACKAGES", 10)
    monkeypatch.setattr(debian, "MAX_ENTRIES", 1)
    with pytest.raises(feed_errors.FeedFormatError, match="more entries"):
        debian.validate(feed_fakes.debian_tracker(two))


def _good_packages(count):
    return {
        f"pkg{n}": {"CVE-2099-0001": {"bookworm": {"status": "open"}}}
        for n in range(count)
    }


@pytest.mark.parametrize(
    "bad",
    [
        {"Upper": {}},
        {"pkg": []},
        {"pkg": {"CVE-2099-0001": {"releases": []}}},
        {"pkg": {"CVE-2099-0001": {"releases": {"Bookworm": {}}}}},
        {"pkg": {"CVE-2099-0001": {"releases": {"bookworm": {}}}}},
        {
            "pkg": {
                "CVE-2099-0001": {
                    "releases": {"bookworm": {"status": "open", "urgency": 3}}
                }
            }
        },
        {
            "pkg": {
                "CVE-2099-0001": {
                    "releases": {
                        "bookworm": {"status": "resolved", "fixed_version": ""}
                    }
                }
            }
        },
        {
            "pkg": {
                "CVE-2099-0001": {
                    "releases": {"bookworm": {"status": "open\u200b"}}
                }
            }
        },
    ],
)
def test_an_unusable_package_is_counted_and_skipped(bad):
    good = json.loads(feed_fakes.debian_tracker(_good_packages(999), filler=0))
    data = json.dumps({**good, **bad}).encode()
    summary = debian.validate(data)
    assert (summary.packages, summary.refused) == (1000, 1)


def test_ten_unusable_packages_over_one_percent_refuse_the_file(monkeypatch):
    monkeypatch.setattr(debian, "MIN_PACKAGES", 1)  # the floor is tested below
    good = json.loads(feed_fakes.debian_tracker(_good_packages(900), filler=0))
    bad = {f"bad{n}": [] for n in range(10)}
    with pytest.raises(feed_errors.FeedFormatError, match="cannot be read"):
        debian.validate(json.dumps({**good, **bad}).encode())
    # Nine are allowed, and so are ten that are under 1%.
    debian.validate(
        json.dumps({**good, **dict(list(bad.items())[:9])}).encode()
    )
    many = json.loads(feed_fakes.debian_tracker(_good_packages(1100), filler=0))
    debian.validate(json.dumps({**many, **bad}).encode())


def _with_raw_package(raw_package_json):
    """A padded tracker file with one more package written as raw JSON."""
    good = feed_fakes.debian_tracker()
    return good[:-1] + b', "pkg": ' + raw_package_json + b"}"


def test_a_key_twice_inside_a_package_makes_that_package_unusable():
    # Python would keep the last: `open` then `resolved`/`0` would read as
    # never affected. The package is counted as unusable instead.
    twice = (
        b'{"CVE-2099-0009": {"releases": {"bookworm": {"status": "open",'
        b' "status": "resolved", "fixed_version": "0"}}}}'
    )
    data = _with_raw_package(twice)
    summary = debian.validate(data)
    assert (summary.packages, summary.refused) == (
        2 + feed_fakes.DEBIAN_FILLER,
        1,
    )
    tracker = debian.index(data, ["pkg", "expat"])
    assert tracker.status("pkg", "CVE-2099-0009", "bookworm") is None
    assert tracker.status("expat", "CVE-2099-0001", "bookworm") is not None


@pytest.mark.parametrize(
    "twice",
    [
        b'{"CVE-2099-0009": {}, "CVE-2099-0009": {}}',
        b'{"CVE-2099-0009": {"releases": {}, "releases": {}}}',
        b'{"CVE-2099-0009": {"releases": {"bookworm": {"status": "open"},'
        b' "bookworm": {"status": "open"}}}}',
    ],
)
def test_a_key_twice_at_any_level_inside_a_package_is_counted(twice):
    assert debian.validate(_with_raw_package(twice)).refused == 1


def test_a_key_twice_in_a_field_that_is_not_read_changes_nothing():
    twice = (
        b'{"CVE-2099-0009": {"releases": {"bookworm": {"status": "open",'
        b' "repositories": {"bookworm": "1", "bookworm": "2"}}}}}'
    )
    data = _with_raw_package(twice)
    assert debian.validate(data).refused == 0
    tracker = debian.index(data, ["pkg"])
    assert tracker.status("pkg", "CVE-2099-0009", "bookworm") == (
        debian.Status("open", None, None)
    )


@pytest.mark.parametrize(
    "cve",
    ["CVE-2099-0001\n", "CVE-2099-\u0661\u0662\u0663\u0664", "CVE-99-0001"],
)
def test_a_cve_key_that_is_not_strictly_a_cve_is_not_kept(cve):
    data = feed_fakes.debian_tracker(
        {
            "expat": {"CVE-2099-0001": {"bookworm": {"status": "open"}}},
            "pkg": {cve: {"bookworm": {"status": "open"}}},
        }
    )
    assert debian.validate(data).cves == 1  # expat's, not the bad key
    tracker = debian.index(data, ["pkg"])
    assert tracker.status("pkg", cve, "bookworm") is None
    assert tracker.status("pkg", cve.strip(), "bookworm") is None


def test_a_file_below_the_floor_or_with_no_supported_release_is_refused():
    small = feed_fakes.debian_tracker(filler=debian.MIN_PACKAGES - 2)
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.validate(small)
    assert str(caught.value) == (
        "Debian tracker: the file has too few packages to be the whole tracker"
    )
    assert debian.validate(
        feed_fakes.debian_tracker(filler=debian.MIN_PACKAGES - 1)
    ).packages == (debian.MIN_PACKAGES)
    # Enough packages, but none for a release in CODENAMES (sid only).
    sid = feed_fakes.debian_tracker(
        {"pkg": {"CVE-2099-0001": {"sid": {"status": "open"}}}}
    )
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.validate(sid)
    assert str(caught.value) == (
        "Debian tracker: the file has no entry for a supported Debian release"
    )
    # A tiny valid file, as the review found, is refused.
    for tiny in (b'{"a": {}}', feed_fakes.debian_tracker(filler=0)):
        with pytest.raises(feed_errors.FeedFormatError, match="too few"):
            debian.validate(tiny)


def test_a_sync_keeps_the_last_snapshot_when_the_new_file_is_too_small(
    con, directory
):
    _sync(con, directory, feed_fakes.Fetcher())
    held = feed_service.load_debian(con, directory, ["expat"])
    small = feed_fakes.Fetcher()
    small.debian = feed_fakes.debian_tracker(filler=0)
    with pytest.raises(service_errors.UserError, match="too few packages"):
        _sync(con, directory, small, now=_T2)
    assert feed_service.load_debian(con, directory, ["expat"])[0] == held[0]


def test_non_ascii_text_is_read_one_byte_a_character():
    # One astral character would make the decoded text four bytes a
    # character. It is read as DEL instead: a value holding it is unusable,
    # and the rest of the file is read as before.
    in_text = json.loads(feed_fakes.debian_tracker())
    in_text["expat"]["CVE-2099-0001"]["description"] = "caf\u00e9 \U0001F600"
    in_status = {
        "pkg": {
            "CVE-2099-0009": {"releases": {"bookworm": {"status": "op\u00e9n"}}}
        }
    }
    data = json.dumps({**in_text, **in_status}, ensure_ascii=False).encode()
    assert any(byte >= 0x80 for byte in data)
    summary = debian.validate(data)
    assert (summary.cves, summary.refused) == (1, 1)
    tracker = debian.index(data, ["expat", "pkg"])
    assert tracker.status("expat", "CVE-2099-0001", "bookworm") == (
        debian.Status("resolved", "2.5.0-1+deb12u1", "not yet assigned")
    )
    text = debian._ascii_text(data)  # pylint: disable=protected-access
    assert text.isascii() and "\x7f" in text
    # A stored snapshot is gzip, unpacked into a bytearray that is
    # overwritten in place; it reads the same.
    packed = gzip.compress(data, mtime=0)
    assert debian.validate(packed) == summary
    assert debian.index(packed, ["expat"]).status(
        "expat", "CVE-2099-0001", "bookworm"
    ) == tracker.status("expat", "CVE-2099-0001", "bookworm")


@pytest.mark.parametrize(
    "data", [b"\xff\xfe", b'{"a": "\xc3"}', b'{"a": "\xed\xa0\x80"}']
)
def test_bytes_that_are_not_utf8_are_still_refused(data):
    with pytest.raises(feed_errors.FeedFormatError, match="not UTF-8"):
        debian.validate(data)


def test_no_error_repeats_the_file():
    hostile = [
        f'{{"{_MARKER}": {{}}, "{_MARKER}": {{}}}}'.encode(),
        f'{{"a": {{}}}} {_MARKER}'.encode(),
        f'{{"a": {_MARKER}}}'.encode(),
        json.dumps({_MARKER.lower(): [_MARKER]}).encode(),
    ]
    for data in hostile:
        try:
            debian.validate(data)
        except feed_errors.FeedFormatError as error:
            assert _MARKER.lower() not in str(error).lower()


# --- the Alpine files --------------------------------------------------------


def _alpine_fetch(files, index=None):
    def fetch(url, _):
        if url == alpine.BASE + "/":
            return index or feed_fakes.alpine_index(tuple(files))
        branch, name = url[len(alpine.BASE) + 1 :].split("/")
        body = files.get(branch, {}).get(name.removesuffix(".json"))
        if body is None:
            raise feed_errors.NotFoundError("no file at that address")
        return body

    return fetch


def test_the_index_gives_release_branches_in_order_and_drops_edge():
    page = feed_fakes.alpine_index(("v3.9", "v3.20", "v3.10"))
    assert alpine.branches(page) == ("v3.9", "v3.10", "v3.20")


@pytest.mark.parametrize(
    "page",
    [
        b"<html>no links</html>",
        b'<a href="edge/">',
        b'<a href="v4.0/">',
        '<a href="v3.1/">é</a>'.encode(),
    ],
)
def test_an_index_with_no_usable_branch_is_refused(page):
    with pytest.raises(feed_errors.FeedFormatError):
        alpine.branches(page)


def test_too_many_branches_are_refused(monkeypatch):
    monkeypatch.setattr(alpine, "MAX_BRANCHES", 2)
    with pytest.raises(feed_errors.FeedFormatError, match="more branches"):
        alpine.branches(feed_fakes.alpine_index(("v3.1", "v3.2", "v3.3")))


def test_download_reads_every_branch_and_keeps_cves_only():
    files = {
        "v3.19": {
            "main": feed_fakes.alpine_file(
                "v3.19",
                "main",
                {
                    "openssl": {
                        "0": ["CVE-2099-0002"],
                        "3.1.4-r1": ["CVE-2099-0001 GHSA-xxxx-yyyy-zzzz"],
                    },
                    "gnutls": {"3.8.0-r0": ["GNUTLS-SA-2099-01-01"]},
                },
            ),
            "community": feed_fakes.alpine_file(
                "v3.19",
                "community",
                {"openssl": {"3.1.4-r2": ["CVE-2099-0001"]}},
            ),
        },
        "v3.20": {"main": feed_fakes.alpine_file("v3.20", "main")},
    }
    pauses = []
    snapshot = alpine.download(_alpine_fetch(files), pauses.append)
    # One pause before each repository file of each branch.
    assert pauses == [alpine.SPACING_SECONDS] * 4
    secdb = alpine.parse(snapshot)
    assert secdb.branches == frozenset({"v3.19", "v3.20"})
    assert secdb.fixes("v3.19", "openssl", "CVE-2099-0001") == (
        "3.1.4-r1",
        "3.1.4-r2",
    )
    assert secdb.fixes("v3.19", "openssl", "CVE-2099-0002") == ("0",)
    assert secdb.fixes("v3.20", "openssl", "CVE-2099-0001") == ()
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0001") == ("1.36.1-r1",)
    assert secdb.fix_count == 4
    # The same data gives the same bytes, so nothing is stored twice.
    assert alpine.download(_alpine_fetch(files), pauses.append) == snapshot


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        feed_fakes.alpine_file("v3.19", "main"),
        feed_fakes.alpine_file("v3.20", "community"),
        json.dumps({"distroversion": "v3.20", "reponame": "main"}).encode(),
        # A key twice at the top level of a file.
        b'{"distroversion": "v3.20", "distroversion": "v3.20",'
        b' "reponame": "main", "packages": []}',
    ],
)
def test_a_wrong_or_broken_file_is_refused(body):
    files = {"v3.20": {"main": body}}
    with pytest.raises(feed_errors.FeedFormatError):
        alpine.download(_alpine_fetch(files), lambda _: None)


def test_an_odd_fix_version_is_kept_for_the_comparator_to_judge():
    # The real v3.25 community file of 2026-12-04 has `2.6.15:-r0`; refusing
    # the file for it would lose every branch. Stage 1 finds it unusable.
    files = {
        "v3.20": {
            "main": feed_fakes.alpine_file(
                "v3.20",
                "main",
                {"oath-toolkit": {"2.6.15:-r0": ["CVE-2099-0001"]}},
            )
        }
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "oath-toolkit", "CVE-2099-0001") == (
        "2.6.15:-r0",
    )


@pytest.mark.parametrize(
    "bad",
    [
        {"a": {"1 0": ["CVE-2099-0001"]}},
        {"a": {"1.0-r0": "CVE"}},
        {"a": {"1.0-r0": [1]}},
        {"a": {"1.0-r0": ["CVE-2099-0001\u200b"]}},
    ],
)
def test_one_unusable_alpine_entry_is_skipped_not_the_download(bad):
    packages = {"busybox": {"1.36.1-r1": ["CVE-2099-0001"]}, **bad}
    files = {
        "v3.20": {"main": feed_fakes.alpine_file("v3.20", "main", packages)}
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0001") == ("1.36.1-r1",)
    assert secdb.fix_count == 1


def test_ten_unusable_alpine_entries_over_one_percent_refuse_the_file():
    good = {f"good{n}": {"1.0-r0": ["CVE-2099-0001"]} for n in range(900)}
    bad = {f"bad {n}": {} for n in range(10)}
    files = {
        "v3.20": {
            "main": feed_fakes.alpine_file("v3.20", "main", {**good, **bad})
        }
    }
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        alpine.download(_alpine_fetch(files), lambda _: None)
    assert str(caught.value) == (
        "Alpine SecDB: too many package entries in a file cannot be read"
    )
    nine = dict(list(bad.items())[:9])
    files["v3.20"]["main"] = feed_fakes.alpine_file(
        "v3.20", "main", {**good, **nine}
    )
    alpine.download(_alpine_fetch(files), lambda _: None)
    many = {f"good{n}": {"1.0-r0": ["CVE-2099-0001"]} for n in range(1100)}
    files["v3.20"]["main"] = feed_fakes.alpine_file(
        "v3.20", "main", {**many, **bad}
    )
    alpine.download(_alpine_fetch(files), lambda _: None)


def test_a_key_twice_inside_an_alpine_entry_skips_that_entry():
    # The last of two versions would be kept; the entry is skipped instead.
    body = (
        b'{"distroversion": "v3.20", "reponame": "main", "packages": ['
        b'{"pkg": {"name": "busybox", "secfixes": {"1.36.1-r1":'
        b' ["CVE-2099-0001"]}}},'
        b'{"pkg": {"name": "musl", "secfixes": {"1.2.5-r1": ["CVE-2099-0002"],'
        b' "1.2.5-r1": ["CVE-2099-0003"]}}}]}'
    )
    files = {"v3.20": {"main": body}}
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0001") == ("1.36.1-r1",)
    assert secdb.fixes("v3.20", "musl", "CVE-2099-0003") == ()
    assert secdb.fix_count == 1


_UNNAMED = [
    b'{"pkg": {"name": "zlib", "name": "zlib", "secfixes": {}}}',
    b'{"pkg": {"name": "zlib ", "secfixes": {}}}',
    b'{"pkg": {"name": 7, "secfixes": {}}}',
    b'{"pkg": {"name": "bad name!", "secfixes": {}}}',
    b'{"pkg": {"secfixes": {}}}',
]


@pytest.mark.parametrize("unnamed", _UNNAMED)
def test_an_unusable_alpine_entry_with_no_readable_name_drops_its_branch(
    unnamed,
):
    # The lost entry
    # could be any package of either file, so the whole branch keeps no fix
    # and its findings are UNKNOWN. Another branch is unchanged.
    main = (
        b'{"distroversion": "v3.20", "reponame": "main", "packages": ['
        b'{"pkg": {"name": "busybox", "secfixes": {"1.36.1-r1":'
        b' ["CVE-2099-0001"]}}},' + unnamed + b"]}"
    )
    files = {
        "v3.20": {
            "main": main,
            "community": feed_fakes.alpine_file(
                "v3.20", "community", {"zlib": {"1.3-r0": ["CVE-2099-0002"]}}
            ),
        },
        "v3.19": {
            "main": feed_fakes.alpine_file(
                "v3.19", "main", {"zlib": {"1.3-r0": ["CVE-2099-0002"]}}
            ),
        },
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0001") == ()
    assert secdb.fixes("v3.20", "zlib", "CVE-2099-0002") == ()
    assert secdb.fixes("v3.19", "zlib", "CVE-2099-0002") == ("1.3-r0",)
    assert secdb.fix_count == 1


@pytest.mark.parametrize("unnamed", _UNNAMED)
def test_an_unnamed_loss_in_main_empties_community_too(unnamed):
    # Owner 2026-12-07: community keeps an older fix of a package, and main
    # loses an entry with no readable name; both files end up empty.
    # The feed's own strict reader, which refuses a name given twice.
    load = alpine._load  # pylint: disable=protected-access
    main = load(
        b'{"distroversion": "v3.20", "reponame": "main", "packages": ['
        + unnamed
        + b"]}"
    )
    community = load(
        feed_fakes.alpine_file(
            "v3.20", "community", {"zlib": {"1.2.13-r0": ["CVE-2099-0002"]}}
        )
    )
    files = {"main": main, "community": community}
    branch = alpine._branch(files, "v3.20")  # pylint: disable=protected-access
    assert branch == {"main": {}, "community": {}}


@pytest.mark.parametrize(
    "cve", ["CVE-2099-0001\n", "CVE-2099-\u0661\u0662\u0663\u0664"]
)
def test_an_alpine_cve_that_is_not_strictly_a_cve_drops_its_entry(cve):
    # Not printable ASCII, so the whole entry is unusable and skipped.
    packages = {
        "busybox": {"1.36.1-r1": [cve, "CVE-2099-0002"]},
        "musl": {"1.2.5-r1": ["CVE-2099-0003"]},
    }
    files = {
        "v3.20": {"main": feed_fakes.alpine_file("v3.20", "main", packages)}
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0002") == ()
    assert secdb.fixes("v3.20", "musl", "CVE-2099-0003") == ("1.2.5-r1",)


def test_an_alpine_id_after_the_cve_is_matched_strictly():
    # Other IDs after a space are dropped; a CVE that is not strict is too.
    packages = {
        "busybox": {"1.36.1-r1": ["CVE-2099-0002 GHSA-x", "CVE-99-0001"]}
    }
    files = {
        "v3.20": {"main": feed_fakes.alpine_file("v3.20", "main", packages)}
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0002") == ("1.36.1-r1",)
    assert secdb.fix_count == 1


def test_a_branch_with_no_file_at_all_is_refused():
    with pytest.raises(feed_errors.FeedFormatError, match="no branch"):
        alpine.download(_alpine_fetch({"v3.20": {}}), lambda _: None)


@pytest.mark.parametrize(
    "stored",
    [
        b"[]",
        json.dumps({"format": 2, "branches": {"v3.20": {}}}).encode(),
        json.dumps({"format": 1, "branches": {}}).encode(),
        json.dumps({"format": 1, "branches": {"edge": {}}}).encode(),
        json.dumps({"format": 1, "branches": {"v3.20": {"x": {}}}}).encode(),
    ],
)
def test_a_stored_snapshot_that_is_not_secdb_is_refused(stored):
    with pytest.raises(feed_errors.FeedFormatError):
        alpine.parse(stored)


def test_no_alpine_error_repeats_a_file():
    bodies = [
        f'{{"distroversion": "{_MARKER}"}}'.encode(),
        feed_fakes.alpine_file(
            "v3.20", "main", {f"{_MARKER} {n}": {} for n in range(10)}
        ),
        feed_fakes.alpine_file(
            "v3.20",
            "main",
            {f"a{n}": {_MARKER + " 1": ["CVE"]} for n in range(10)},
        ),
    ]
    for body in bodies:
        with pytest.raises(feed_errors.FeedFormatError) as caught:
            alpine.download(
                _alpine_fetch({"v3.20": {"main": body}}), lambda _: None
            )
        assert _MARKER not in str(caught.value)
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        alpine.branches(f'<a href="{_MARKER}/">'.encode())
    assert _MARKER not in str(caught.value)


# --- the gzip request --------------------------------------------------------


def test_the_gzip_fetchers_ask_for_gzip(monkeypatch):
    seen = []

    def fake_fetch(url, *, max_bytes, ca_bundle=None, **options):
        seen.append((url, max_bytes, ca_bundle, options["gzip"]))
        return b"{}"

    monkeypatch.setattr(http, "fetch", fake_fetch)
    http.gzip_download("https://example.test/a", 5)
    http.gzip_fetcher_for("ca.pem")("https://example.test/b", 6)
    assert seen == [
        ("https://example.test/a", 5, None, True),
        ("https://example.test/b", 6, "ca.pem", True),
    ]


def test_the_real_default_asks_for_gzip_and_a_test_fake_is_kept(monkeypatch):
    assert feed_service.default_gzip_fetcher() is http.gzip_download
    fake = feed_fakes.Fetcher()
    monkeypatch.setattr(feed_service, "default_fetcher", lambda: fake)
    assert feed_service.default_gzip_fetcher() is fake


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
    kwargs.setdefault("amazon_enabled", False)
    kwargs.setdefault("ubuntu_enabled", False)
    kwargs.setdefault("sleep", lambda _: None)
    return feed_service.sync_feeds(
        con, directory, now=now, fetcher=network, **kwargs
    )


def _urls(network, host):
    return [u for u in network.urls if host in u]


def test_both_are_downloaded_by_default_and_stored(con, directory):
    network = feed_fakes.Fetcher()
    results = _sync(con, directory, network)
    by_feed = {r.feed: r for r in results}
    assert [r.feed for r in results][-2:] == [_DEBIAN, _ALPINE]
    assert (by_feed[_DEBIAN].changed, by_feed[_DEBIAN].record_count) == (
        True,
        1,
    )
    assert (by_feed[_ALPINE].changed, by_feed[_ALPINE].record_count) == (
        True,
        1,
    )
    assert by_feed[_DEBIAN].snapshot.local_path.endswith(".json.gz")
    stored = directory / by_feed[_DEBIAN].snapshot.local_path
    assert gzip.decompress(stored.read_bytes()) == feed_fakes.debian_tracker()
    assert stored.stat().st_mode & 0o777 == 0o600
    assert _urls(network, "security-tracker.debian.org") == [debian.URL]
    assert _urls(network, "secdb.alpinelinux.org") == [
        "https://secdb.alpinelinux.org/",
        "https://secdb.alpinelinux.org/v3.20/main.json",
        "https://secdb.alpinelinux.org/v3.20/community.json",
    ]


def test_no_request_names_anything_of_the_users(con, directory, tmp_path):
    # Every Debian and Alpine address is fixed or comes from Alpine's own
    # index; none depends on what is in the database. A finding is stored
    # first, so a URL built from fleet data would show.
    report = tmp_path / "trivy.json"
    report.write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "host-001.example.test/team/app:1",
                "ArtifactType": "container_image",
                "Metadata": {"OS": {"Family": "debian", "Name": "12.7"}},
                "Results": [
                    {
                        "Class": "os-pkgs",
                        "Type": "debian",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-45491",
                                "PkgName": "expat",
                                "InstalledVersion": "2.5.0-1",
                                "Severity": "HIGH",
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ingest_service.ingest_file(con, report, now=_T1)
    network = feed_fakes.Fetcher()
    _sync(con, directory, network)
    sent = _urls(network, "debian.org") + _urls(network, "alpinelinux")
    assert sent
    for url in sent:
        for value in ("CVE", "45491", "host-001", "example.test", "expat"):
            assert value.lower() not in url.lower()


def test_switched_off_nothing_is_requested(con, directory):
    network = feed_fakes.Fetcher()
    results = _sync(
        con, directory, network, debian_enabled=False, alpine_enabled=False
    )
    assert not _urls(network, "debian.org")
    assert not _urls(network, "alpinelinux")
    assert _DEBIAN not in [r.feed for r in results]
    assert feed_service.load_debian(con, directory, ["expat"]) is None
    assert feed_service.load_alpine(con, directory) is None


def test_a_second_sync_of_the_same_data_is_unchanged(con, directory):
    _sync(con, directory, feed_fakes.Fetcher())
    again = _sync(con, directory, feed_fakes.Fetcher(), now=_T2)
    assert [r.changed for r in again if r.feed in (_DEBIAN, _ALPINE)] == [
        False,
        False,
    ]


def test_a_gzipped_answer_is_the_same_snapshot(con, directory):
    _sync(con, directory, feed_fakes.Fetcher())
    network = feed_fakes.Fetcher()
    network.debian = gzip.compress(network.debian, mtime=7)
    again = _sync(con, directory, network, now=_T2)
    assert [r.changed for r in again if r.feed == _DEBIAN] == [False]


def test_offline_and_switched_off_report_stored_snapshots(con, directory):
    _sync(con, directory, feed_fakes.Fetcher())
    quiet = feed_fakes.Fetcher()
    offline = _sync(con, directory, quiet, now=_T2, offline=True)
    off = _sync(
        con,
        directory,
        quiet,
        now=_T2,
        offline=True,
        debian_enabled=False,
        alpine_enabled=False,
    )
    assert not quiet.calls
    for results in (offline, off):
        assert [(r.feed, r.changed) for r in results][-2:] == [
            (_DEBIAN, False),
            (_ALPINE, False),
        ]


def test_a_database_without_them_syncs_offline(con, directory):
    _sync(
        con,
        directory,
        feed_fakes.Fetcher(),
        debian_enabled=False,
        alpine_enabled=False,
    )
    results = _sync(con, directory, feed_fakes.Fetcher(), now=_T2, offline=True)
    assert {_DEBIAN, _ALPINE}.isdisjoint(r.feed for r in results)


def test_a_bad_debian_file_is_not_stored_and_the_rest_are_kept(con, directory):
    network = feed_fakes.Fetcher()
    network.debian = b'{"a": {}, "a": {}}'
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(con, directory, network)
    assert str(caught.value) == (
        "debian_tracker: Debian tracker: the file names a package twice"
    )
    assert [r.feed for r in caught.value.results][-1] == (
        enums.FeedName.REDHAT_CSAF
    )
    assert feed_service.load_debian(con, directory, ["a"]) is None


def test_an_alpine_failure_keeps_debian(con, directory):
    network = feed_fakes.Fetcher()
    network.overrides["secdb.alpinelinux.org/v3.20/main.json"] = (
        feed_errors.FetchError("request failed: TimeoutError")
    )
    with pytest.raises(feed_service.PartialSyncError) as caught:
        _sync(con, directory, network)
    assert str(caught.value) == "alpine_secdb: request failed: TimeoutError"
    assert [r.feed for r in caught.value.results][-1] == _DEBIAN
    assert feed_service.load_alpine(con, directory) is None


def test_a_stored_file_that_changed_on_disk_is_refused(con, directory):
    results = _sync(con, directory, feed_fakes.Fetcher())
    for result in results[-2:]:
        (directory / result.snapshot.local_path).write_bytes(b"tampered")
    with pytest.raises(service_errors.UserError):
        feed_service.load_debian(con, directory, ["expat"])
    with pytest.raises(service_errors.UserError):
        feed_service.load_alpine(con, directory)


# --- the size floor and the releases of a stored snapshot ---------------------


def test_a_stored_debian_snapshot_is_read_under_the_floor_and_the_releases():
    small = feed_fakes.debian_tracker(filler=debian.MIN_PACKAGES - 2)
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.index(small, ["pkg"])
    assert str(caught.value) == (
        "Debian tracker: the file has too few packages to be the whole tracker"
    )
    sid = feed_fakes.debian_tracker(
        {"pkg": {"CVE-2099-0001": {"sid": {"status": "open"}}}}
    )
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.index(sid, ["pkg"])
    assert str(caught.value) == (
        "Debian tracker: the file has no entry for a supported Debian release"
    )


def test_a_stored_debian_snapshot_with_too_many_bad_packages_is_refused():
    good = json.loads(feed_fakes.debian_tracker())
    bad = {f"bad{n}": [] for n in range(30)}
    data = json.dumps({**good, **bad}).encode()
    with pytest.raises(feed_errors.FeedFormatError) as caught:
        debian.index(data, ["pkg"])
    assert str(caught.value) == (
        "Debian tracker: too many packages in the file cannot be read"
    )


def _alpine_two_entries(unusable):
    """A `main` file with two `busybox` entries and one other package."""
    return json.dumps(
        {
            "distroversion": "v3.20",
            "reponame": "main",
            "packages": [
                {"pkg": {"name": "busybox", "secfixes": unusable[0]}},
                {"pkg": {"name": "busybox", "secfixes": unusable[1]}},
                {
                    "pkg": {
                        "name": "zlib",
                        "secfixes": {"1.3-r0": ["CVE-2099-0001"]},
                    }
                },
            ],
        }
    ).encode()


@pytest.mark.parametrize("bad_first", [False, True])
def test_a_package_with_one_unusable_entry_loses_every_entry_in_the_file(
    bad_first,
):
    usable = {"1.36.1-r1": ["CVE-2099-0001"]}
    unusable = {"1.36.1-r3": "not a list"}  # Held the newer fix.
    pair = (unusable, usable) if bad_first else (usable, unusable)
    files = {
        "v3.20": {
            "main": _alpine_two_entries(pair),
            "community": feed_fakes.alpine_file(
                "v3.20",
                "community",
                {"busybox": {"1.36.1-r0": ["CVE-2099-0001"]}},
            ),
        }
    }
    secdb = alpine.parse(alpine.download(_alpine_fetch(files), lambda _: None))
    # Not "1.36.1-r1": 1.36.1-r2 would read as fixed against a lost r3.
    # The other repository's older entry
    # is dropped too, across the branch; the other package is kept.
    assert secdb.fixes("v3.20", "busybox", "CVE-2099-0001") == ()
    assert secdb.fixes("v3.20", "zlib", "CVE-2099-0001") == ("1.3-r0",)
    assert secdb.fix_count == 1
