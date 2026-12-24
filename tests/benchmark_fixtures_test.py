"""No local path, user name or machine name in a benchmark fixture (GO-D7).

The scanner benchmark commits trimmed scanner output of public targets, and
trimmed public feed snapshots, checked for this machine's names only
(SB-D2, `tools/benchmark/trim.py`). This test
fails if any fixture still holds a path on the machine that scanned it, or the
name of the user or machine running the tests. A path inside a scanned folder
(`/benchmark/pygoat/requirements.txt`, or Grype's `/requirements.txt`) is not
local, so it is allowed.
"""

import bz2
import getpass
import gzip
import io
import pathlib
import re
import socket
import tarfile
import zipfile

import pytest

_FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "benchmark"
_LOCAL_PATH = re.compile(
    r"/Users/|/home/|/private/|/var/folders/|(?<![A-Za-z0-9])/tmp/|"
    r"(?<![A-Za-z])[A-Za-z]:\\\\|~/"
)
"""A home folder, a temporary folder, a Windows drive, or `~`."""


def _text(path: pathlib.Path) -> str:
    """A fixture's text, unpacked for the compressed feed snapshots."""
    data = path.read_bytes()
    if path.suffix == ".gz":
        data = gzip.decompress(data)
    elif path.suffix == ".bz2":
        data = bz2.decompress(data)
    elif path.suffix == ".zip":
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            data = b"\n".join(archive.read(n) for n in archive.namelist())
    elif path.name.endswith(".tar.xz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tar:
            data = b"\n".join(
                handle.read()
                for member in tar
                if member.isfile() and (handle := tar.extractfile(member))
            )
    return data.decode("utf-8")


_SHARED_ACCOUNTS = frozenset({"runner"})
"""Account names that hosted CI machines share, which name no one. GitHub's
hosted runners run as `runner`, a word public feed data uses too
(`python3-network-runner` in Red Hat's CSAF files)."""


def _own_names() -> list[str]:
    """The user and machine names of the machine running the tests."""
    names = {getpass.getuser(), socket.gethostname().split(".")[0]}
    # A very short name would match inside ordinary words.
    return sorted(
        n
        for n in names
        if n and len(n) >= 4 and n.lower() not in _SHARED_ACCOUNTS
    )


def test_a_shared_ci_account_name_is_not_looked_for(monkeypatch):
    monkeypatch.setattr(getpass, "getuser", lambda: "runner")
    monkeypatch.setattr(socket, "gethostname", lambda: "example-host-one")

    assert _own_names() == ["example-host-one"]


def _problems(text: str, names: list[str], paths: bool = True) -> list[str]:
    """What a fixture's text leaks: the kinds, never the text itself.

    Args:
        text: The fixture's text.
        names: This machine's user and host names.
        paths: Look for local paths too. Off for the feed snapshots, public
            vendor data whose advisories quote example paths (`/tmp/...`).

    Returns:
        The kinds of leak found.
    """
    found = []
    if paths and _LOCAL_PATH.search(text):
        found.append("a local path")
    lowered = text.lower()
    found.extend(
        "this machine's user or host name"
        for name in names
        if name.lower() in lowered
    )
    return found


@pytest.mark.parametrize(
    "text, expected",
    [
        ('{"target": "/benchmark/pygoat"}', []),
        ('{"path": "/requirements.txt"}', []),
        ('{"purl": "pkg:npm/example@1.0.0"}', []),
        ('{"target": "/Users/someone/app"}', ["a local path"]),
        ('{"target": "/home/someone/app"}', ["a local path"]),
        ('{"file": "/private/var/x"}', ["a local path"]),
        ('{"file": "/tmp/x.json"}', ["a local path"]),
        ('{"file": "/var/folders/ab/x"}', ["a local path"]),
        ('{"file": "C:\\\\Users\\\\x"}', ["a local path"]),
        ('{"file": "~/scans"}', ["a local path"]),
        ('{"name": "example-host-one"}', ["this machine's user or host name"]),
    ],
)
def test_the_check_finds_what_it_should(text, expected):
    assert _problems(text, ["example-host-one"]) == expected


def test_no_fixture_leaks_a_local_path_or_name():
    leaks = {
        path.name: problems
        for path in sorted(_FIXTURES.rglob("*"))
        if path.is_file()
        and (
            problems := _problems(
                _text(path), _own_names(), "feeds" not in path.parts
            )
        )
    }
    assert not leaks
