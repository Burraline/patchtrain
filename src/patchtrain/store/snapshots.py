"""Stored copies of external feeds.

Each snapshot is a file on disk plus a `feed_snapshots` row holding its
SHA-256. Content is never overwritten, so a past run can be reproduced
exactly, including offline.
"""

import contextlib
import datetime
import errno
import hashlib
import logging
import os
import pathlib
import re
import shutil
import stat
from collections.abc import Collection, Iterator

import duckdb

from patchtrain.domain import enums, records
from patchtrain.store import timeutil

_DIR_MODE = 0o700
_FILE_MODE = 0o600
_ID_TIME_FORMAT = "%Y%m%dT%H%M%SZ"
_LOGGER = logging.getLogger(__name__)


class SnapshotCorruptError(Exception):
    """A stored file no longer matches its recorded hash, or is missing."""


class LinkedFolderError(Exception):
    """A feed folder or its staging folder is a symbolic link.

    Nothing is written, moved or deleted through it. The message names only
    the feed and the folder, and is safe to print.
    """


class InvalidSnapshotError(ValueError):
    """A stored snapshot row fails the checks of a snapshot record.

    This is a database edited by hand (a path that climbs out of the snapshot
    folder, say). The message names only the snapshot ID, quoted, and never
    the stored values, so it is safe to print.
    """


class _Linked(Exception):
    """A folder below the snapshot root is a symbolic link, or not a folder.

    Attributes:
        folder: The folder's name.
        what: What it is instead of a folder, for a message: `a symbolic
            link` or `not a folder` (a file or another kind of entry).
    """

    def __init__(self, folder: str, what: str = "a symbolic link") -> None:
        super().__init__(folder)
        self.folder = folder
        self.what = what


_OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY


@contextlib.contextmanager
def _folder(
    directory: pathlib.Path, feed_name: enums.FeedName, *parts: str
) -> Iterator[int | None]:
    """Opens a feed folder without following a link below the snapshot root.

    The snapshot root itself may be a link: it is where the user chose to
    keep snapshots (V1B-D46). Every folder below it, from the feed's
    own folder down, is opened with `O_NOFOLLOW` relative to the one above,
    so the open handle is the real folder even if a path is swapped for a
    link afterwards. Steps that delete files work through the handle.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
        *parts: Folders below the feed's own folder (`files`).

    Yields:
        The open folder's descriptor, or None when a folder is missing.

    Raises:
        _Linked: A folder from the feed's own folder down is a symbolic
            link (or not a folder); it carries that folder's name.
    """
    try:
        held = os.open(directory, _OPEN_DIR)
    except FileNotFoundError:
        yield None
        return
    try:
        for part in (feed_name.value, *parts):
            found = _open_below(held, part)
            os.close(held)
            held = -1 if found is None else found
            if found is None:
                break
        yield held if held >= 0 else None
    finally:
        if held >= 0:
            os.close(held)


def _open_below(held: int, part: str) -> int | None:
    """Opens one folder inside an open folder without following a link.

    Args:
        held: Descriptor of the open folder above.
        part: Name of the folder to open inside it.

    Returns:
        The new folder's descriptor (the caller closes it), or None when
        the folder is missing.

    Raises:
        _Linked: The folder is a symbolic link (or not a folder).
    """
    try:
        return os.open(part, _OPEN_DIR | os.O_NOFOLLOW, dir_fd=held)
    except FileNotFoundError:
        return None
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            # Linux gives ENOTDIR for a link too, so look at what it is.
            try:
                kind = os.stat(part, dir_fd=held, follow_symlinks=False)
            except OSError:
                kind = None
            link = kind is None or stat.S_ISLNK(kind.st_mode)
            raise _Linked(
                part, "a symbolic link" if link else "not a folder"
            ) from error
        raise


def _linked_message(feed_name: enums.FeedName, linked: _Linked) -> str:
    hint = (
        "Remove the link" if linked.what == "a symbolic link" else "Remove it"
    )
    return (
        f"{feed_name.value}: the {linked.folder} folder is {linked.what};"
        f" nothing was stored. {hint} and sync again"
    )


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _row_to_record(row: tuple[object, ...]) -> records.SnapshotRecord:
    snapshot_id, feed_name, fetched_at, content_sha256, local_path = row
    assert isinstance(fetched_at, datetime.datetime)
    try:
        return records.SnapshotRecord(
            snapshot_id=str(snapshot_id),
            feed_name=enums.FeedName(feed_name),
            fetched_at=timeutil.from_db(fetched_at),
            content_sha256=str(content_sha256),
            local_path=str(local_path),
        )
    except ValueError:
        raise InvalidSnapshotError(
            f"the stored row of snapshot {str(snapshot_id)!r} is not valid"
        ) from None


def validators(
    con: duckdb.DuckDBPyConnection, snapshot: records.SnapshotRecord
) -> tuple[str | None, str | None] | None:
    """The HTTP validators stored with a snapshot.

    Args:
        con: An open connection.
        snapshot: The feed's newest snapshot.

    Returns:
        Its `ETag` and `Last-Modified`, or None when none were stored for
        this snapshot.
    """
    row = con.execute(
        "SELECT etag, last_modified FROM feed_validators"
        " WHERE feed_name = ? AND snapshot_id = ?",
        [snapshot.feed_name.value, snapshot.snapshot_id],
    ).fetchone()
    return (row[0], row[1]) if row else None


def set_validators(
    con: duckdb.DuckDBPyConnection,
    snapshot: records.SnapshotRecord,
    etag: str | None,
    last_modified: str | None,
) -> None:
    """Stores the HTTP validators of a feed's newest snapshot.

    Args:
        con: An open, writable connection.
        snapshot: The snapshot the server's answer matches.
        etag: The `ETag` it sent, or None.
        last_modified: The `Last-Modified` it sent, or None. With neither,
            the feed's row is removed.
    """
    con.execute(
        "DELETE FROM feed_validators WHERE feed_name = ?",
        [snapshot.feed_name.value],
    )
    if etag or last_modified:
        con.execute(
            "INSERT INTO feed_validators VALUES (?, ?, ?, ?)",
            [
                snapshot.feed_name.value,
                snapshot.snapshot_id,
                etag,
                last_modified,
            ],
        )


def latest_snapshot(
    con: duckdb.DuckDBPyConnection, feed_name: enums.FeedName
) -> records.SnapshotRecord | None:
    """Returns the newest snapshot of a feed, or None if there is none."""
    row = con.execute(
        "SELECT snapshot_id, feed_name, fetched_at, content_sha256,"
        " local_path FROM feed_snapshots WHERE feed_name = ?"
        " ORDER BY fetched_at DESC, snapshot_id DESC LIMIT 1",
        [feed_name.value],
    ).fetchone()
    return _row_to_record(row) if row else None


def all_snapshots(
    con: duckdb.DuckDBPyConnection, feed_name: enums.FeedName
) -> list[records.SnapshotRecord]:
    """Returns every snapshot of a feed, oldest first.

    Args:
        con: An open connection.
        feed_name: Which feed.

    Returns:
        The snapshot records, ordered by fetch time and then ID.
    """
    rows = con.execute(
        "SELECT snapshot_id, feed_name, fetched_at, content_sha256,"
        " local_path FROM feed_snapshots WHERE feed_name = ?"
        " ORDER BY fetched_at, snapshot_id",
        [feed_name.value],
    ).fetchall()
    return [_row_to_record(row) for row in rows]


def _unique_id(
    con: duckdb.DuckDBPyConnection,
    feed_name: enums.FeedName,
    fetched_at: datetime.datetime,
) -> str:
    """Builds `<feed>-<UTC time>`, adding `-2`, `-3` on a clash."""
    base = f"{feed_name.value}-{fetched_at.strftime(_ID_TIME_FORMAT)}"
    candidate, number = base, 1
    while con.execute(
        "SELECT count(*) FROM feed_snapshots WHERE snapshot_id = ?",
        [candidate],
    ).fetchone() != (0,):
        number += 1
        candidate = f"{base}-{number}"
    return candidate


def write_snapshot(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    feed_name: enums.FeedName,
    content: bytes,
    *,
    fetched_at: datetime.datetime,
    extension: str,
) -> tuple[records.SnapshotRecord, bool]:
    """Stores `content` as a snapshot unless it matches the newest one.

    Args:
        con: An open connection.
        directory: Root directory for snapshot files; created if missing.
        feed_name: Which feed this is.
        content: The validated bytes as downloaded.
        fetched_at: Download time (time-zone aware).
        extension: File extension without a dot, for example `json`.

    Returns:
        The snapshot record, and True if a new snapshot was written or False
        if the newest existing snapshot already has identical content and
        its file still passes its hash check. A newest snapshot whose file
        is missing or changed is not reused: the content is stored as a new
        snapshot, so one good download recovers.
    """
    digest = _sha256(content)
    newest = latest_snapshot(con, feed_name)
    if newest is not None and newest.content_sha256 == digest:
        try:
            read_snapshot(directory, newest)
        except SnapshotCorruptError:
            pass
        else:
            return newest, False

    snapshot_id = _unique_id(con, feed_name, fetched_at)
    relative = f"{feed_name.value}/{snapshot_id}.{extension}"
    target = directory / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, _DIR_MODE)
    _chmod_private(directory, feed_name)
    temporary = target.with_name(target.name + ".part")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, _FILE_MODE
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    os.replace(temporary, target)

    con.execute(
        "INSERT INTO feed_snapshots (snapshot_id, feed_name, fetched_at,"
        " content_sha256, local_path) VALUES (?, ?, ?, ?, ?)",
        [
            snapshot_id,
            feed_name.value,
            timeutil.to_db(fetched_at),
            digest,
            relative,
        ],
    )
    record = records.SnapshotRecord(
        snapshot_id=snapshot_id,
        feed_name=feed_name,
        fetched_at=fetched_at,
        content_sha256=digest,
        local_path=relative,
    )
    return record, True


_STAGING = "staging"


def _blob_path(
    directory: pathlib.Path,
    feed_name: enums.FeedName,
    sha256: str,
    *,
    staged: bool = False,
) -> pathlib.Path:
    """Returns where a file of a multi-file feed is stored.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
        sha256: Hash of the unpacked file, as hex. It must already have been
            validated (it becomes part of a path).
        staged: The staging folder instead of the final one.

    Returns:
        The path of `<sha256>.gz` in the feed's folder.
    """
    folder = _STAGING if staged else "files"
    return directory / feed_name.value / folder / f"{sha256}.gz"


def _private_dir(directory: pathlib.Path, feed_name: enums.FeedName) -> None:
    """Creates the feed's folders under `directory` with mode 0700.

    The root is the user's choice and is made private where it points. The
    feed's own folder is made private through a handle that does not follow
    a link, so a linked feed folder keeps its target's mode.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
    """
    directory.mkdir(parents=True, exist_ok=True)
    try:
        os.mkdir(directory / feed_name.value, _DIR_MODE)
    except FileExistsError:
        pass  # A real folder, or a link that `_chmod_private` leaves alone.
    os.chmod(directory, _DIR_MODE)
    _chmod_private(directory, feed_name)


def _chmod_private(
    directory: pathlib.Path, feed_name: enums.FeedName, *parts: str
) -> None:
    """Makes a feed folder mode 0700 through a handle, never through a link.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
        *parts: Folders below the feed's own folder.
    """
    try:
        with _folder(directory, feed_name, *parts) as held:
            if held is not None:
                os.fchmod(held, _DIR_MODE)
    except _Linked:
        pass  # A link's target keeps its own mode.


def write_blob(
    directory: pathlib.Path,
    feed_name: enums.FeedName,
    sha256: str,
    content: bytes,
    *,
    staged: bool = False,
) -> None:
    """Stores one file of a multi-file feed, named by the hash of its source.

    The name is the SHA-256 of the unpacked file, which the caller computed;
    a file that already exists is left alone. No database row: the feed's
    manifest snapshot lists the hashes.

    Args:
        directory: Root directory for snapshot files; created if missing.
        feed_name: Which feed this is.
        sha256: Hash of the unpacked file, as hex.
        content: The bytes to store (gzipped by the caller).
        staged: Write to the feed's staging folder. `commit_staged` moves
            staged files into place once the whole sync has validated.

    Raises:
        LinkedFolderError: `staged` is set and the feed's folder or its
            staging folder is a symbolic link. Nothing is written through it.
    """
    target = _blob_path(directory, feed_name, sha256, staged=staged)
    if staged:
        _refuse_linked_staging(directory, feed_name)
    if target.exists() or (
        staged and _blob_path(directory, feed_name, sha256).exists()
    ):
        return
    _private_dir(directory, feed_name)
    target.parent.mkdir(exist_ok=True)
    _chmod_private(directory, feed_name, target.parent.name)
    temporary = target.with_name(target.name + ".part")
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _FILE_MODE
    )
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    os.replace(temporary, target)


def _warn_linked(feed_name: enums.FeedName, linked: _Linked) -> None:
    """Logs that a step left a linked folder alone.

    Args:
        feed_name: Which feed.
        linked: The folder (the feed's own, `files`, `download`), and what
            it is instead of a folder.
    """
    _LOGGER.warning(
        "%s: the %s folder is %s; files in it are not touched",
        feed_name.value,
        linked.folder,
        linked.what,
    )


def _refuse_linked_staging(
    directory: pathlib.Path, feed_name: enums.FeedName
) -> None:
    """Stops a sync whose feed folder or staging folder is a symbolic link.

    Staged files would land outside the snapshot directory and never be
    moved into place, so a manifest written after would list missing files.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed, for the message.

    Raises:
        LinkedFolderError: The feed's folder or its staging folder is a
            symbolic link.
    """
    try:
        with _folder(directory, feed_name, _STAGING):
            pass
    except _Linked as linked:
        raise LinkedFolderError(_linked_message(feed_name, linked)) from None


def commit_staged(directory: pathlib.Path, feed_name: enums.FeedName) -> None:
    """Moves every staged file into the feed's `files` folder.

    A linked `files` folder keeps its mode; the files are still moved into
    it, as reads follow it too. The feed, staging and `files` folders are
    each opened once and the files are moved between those handles, so a
    folder swapped for a link after it was opened is not followed (spec
    V1B-D46).

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.

    Raises:
        LinkedFolderError: The feed's folder or its staging folder is a
            symbolic link. Nothing is moved.
    """
    try:
        with _folder(directory, feed_name) as feed_held:
            if feed_held is None:
                return
            staging_held = _open_below(feed_held, _STAGING)
            if staging_held is None:
                return
            try:
                files_held = _open_files(feed_held)
                try:
                    with os.scandir(staging_held) as entries:
                        names = [entry.name for entry in entries]
                    for name in names:
                        os.replace(
                            name,
                            name,
                            src_dir_fd=staging_held,
                            dst_dir_fd=files_held,
                        )
                finally:
                    os.close(files_held)
            finally:
                os.close(staging_held)
            os.rmdir(_STAGING, dir_fd=feed_held)
    except _Linked as linked:
        raise LinkedFolderError(_linked_message(feed_name, linked)) from None


def _open_files(feed_held: int) -> int:
    """Opens the feed's `files` folder, creating it mode 0700 if missing.

    A real folder is opened without following a link and made private
    through the handle. A linked `files` folder is followed, as reads
    follow it too, and its target keeps its mode.

    Args:
        feed_held: Descriptor of the feed's own folder.

    Returns:
        The `files` folder's descriptor; the caller closes it.
    """
    try:
        os.mkdir("files", _DIR_MODE, dir_fd=feed_held)
    except FileExistsError:
        pass
    try:
        held = _open_below(feed_held, "files")
    except _Linked:
        return os.open("files", _OPEN_DIR, dir_fd=feed_held)
    assert held is not None  # Created just above.
    os.fchmod(held, _DIR_MODE)
    return held


_BLOB_NAME = re.compile(r"[0-9a-f]{64}\.gz")


def remove_unreferenced_blobs(
    directory: pathlib.Path,
    feed_name: enums.FeedName,
    referenced: Collection[str],
) -> int:
    """Deletes stored files of a multi-file feed that no manifest lists.

    A crash between moving files into place and writing the manifest leaves
    files nothing refers to. Only files named `<64 hex digits>.gz` directly
    in the feed's `files` folder are considered, and none when that folder
    or the feed's own folder is a symbolic link. The files are listed and
    deleted through a handle on the real folder, so a folder swapped for a
    link during the step is not followed.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
        referenced: Every hash that any stored manifest of the feed lists.

    Returns:
        How many files were deleted.
    """
    keep = set(referenced)
    removed = 0
    try:
        with _folder(directory, feed_name, "files") as held:
            if held is None:
                return 0
            with os.scandir(held) as entries:
                for entry in entries:
                    if (
                        entry.is_file(follow_symlinks=False)
                        and _BLOB_NAME.fullmatch(entry.name)
                        and entry.name[: -len(".gz")] not in keep
                    ):
                        os.unlink(entry.name, dir_fd=held)
                        removed += 1
    except _Linked as linked:
        _warn_linked(feed_name, linked)
        return 0
    return removed


def discard_staged(directory: pathlib.Path, feed_name: enums.FeedName) -> None:
    """Deletes the feed's staging folder, if any.

    A linked staging or feed folder is left alone: neither the link nor the
    files it points to are deleted.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
    """
    try:
        with _folder(directory, feed_name) as held:
            if held is not None:
                # Relative to the real feed folder; `rmtree` refuses a link.
                shutil.rmtree(_STAGING, dir_fd=held, ignore_errors=True)
    except _Linked:
        return


def download_path(
    directory: pathlib.Path,
    feed_name: enums.FeedName,
    name: str,
    *,
    keep: Collection[str] = (),
) -> pathlib.Path:
    """Where a large download for `feed_name` is kept while it is fetched.

    The folder is private. A partial file here is continued by the next
    download. Files of other names (older archives) are deleted, except
    those in `keep` (such as the partial file's ETag), so
    abandoned partial downloads do not pile up, unless that folder or the
    feed's own folder is a symbolic link; they are listed and deleted
    through a handle on the real folder. `name` must come from a validated
    source (no path parts).

    A feed folder or `download` folder that is a symbolic link, or not a
    folder, is refused before anything is created or downloaded, so no
    archive is written through it.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed.
        name: The download's file name.
        keep: Other file names in the folder to leave alone.

    Returns:
        The path to download to.

    Raises:
        LinkedFolderError: The feed's folder or its `download` folder is a
            symbolic link, or not a folder.
    """
    _private_dir(directory, feed_name)
    target = directory / feed_name.value / "download"
    target = target / pathlib.Path(name).name
    kept = {target.name, *(pathlib.Path(other).name for other in keep)}
    try:
        with _folder(directory, feed_name) as feed_held:
            if feed_held is None:
                return target
            try:  # Through the handle: never inside a linked feed folder.
                os.mkdir("download", _DIR_MODE, dir_fd=feed_held)
            except FileExistsError:
                pass
        with _folder(directory, feed_name, "download") as held:
            if held is None:
                return target
            os.fchmod(held, _DIR_MODE)
            with os.scandir(held) as entries:
                for entry in entries:
                    if entry.name not in kept and entry.is_file(
                        follow_symlinks=False
                    ):
                        os.unlink(entry.name, dir_fd=held)
    except _Linked as linked:
        raise LinkedFolderError(_linked_message(feed_name, linked)) from None
    return target


def file_sha256(path: pathlib.Path) -> str:
    """Returns the SHA-256 of a file on disk as hex, reading it in chunks."""
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read_blob(
    directory: pathlib.Path, feed_name: enums.FeedName, sha256: str
) -> bytes:
    """Reads a stored file. The caller checks the hash after unpacking.

    Args:
        directory: Root directory for snapshot files.
        feed_name: Which feed the file belongs to.
        sha256: The file's name, its content hash as hex.

    Returns:
        The file's bytes.

    Raises:
        SnapshotCorruptError: The file is missing.
    """
    try:
        return _blob_path(directory, feed_name, sha256).read_bytes()
    except OSError as error:
        raise SnapshotCorruptError(
            f"stored {feed_name.value} file {sha256[:12]} is missing"
        ) from error


def sha256_hex(content: bytes) -> str:
    """Returns the SHA-256 of `content` as hex, the hash used everywhere.

    Args:
        content: The bytes to hash.

    Returns:
        64 lower-case hex characters.
    """
    return _sha256(content)


def read_snapshot(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> bytes:
    """Reads a snapshot's bytes and checks them against the stored hash.

    Args:
        directory: Root directory for snapshot files.
        snapshot: The snapshot to read.

    Returns:
        The snapshot's bytes.

    Raises:
        SnapshotCorruptError: The file is missing or its hash differs.
    """
    path = directory / snapshot.local_path
    try:
        content = path.read_bytes()
    except OSError as error:
        raise SnapshotCorruptError(
            f"snapshot file for {snapshot.snapshot_id} is missing"
        ) from error
    if _sha256(content) != snapshot.content_sha256:
        raise SnapshotCorruptError(
            f"snapshot {snapshot.snapshot_id} does not match its hash"
        )
    return content


def _extract_name(snapshot: records.SnapshotRecord) -> str:
    """The extract's file name, in the snapshot's feed folder."""
    return f"{snapshot.snapshot_id}.extract.json.gz"


def write_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    snapshot: records.SnapshotRecord,
    content: bytes,
    *,
    format_version: int,
    built_at: datetime.datetime,
) -> None:
    """Stores an extract of a snapshot and records its hash.

    An earlier extract of the same snapshot is replaced. The file is
    written mode 0600 beside the snapshot, to a `.part` file opened with
    `O_EXCL` (a stale plain one is unlinked first, never written
    through; a linked one is refused), then moved into place, and the row
    is written after it.

    Args:
        con: An open, writable connection.
        directory: Root directory for snapshot files.
        snapshot: The snapshot the extract was built from.
        content: The extract's bytes.
        format_version: The extract format, so a later version can rebuild.
        built_at: When it was built (time-zone aware).
    """
    relative = f"{snapshot.feed_name.value}/{_extract_name(snapshot)}"
    target = directory / relative
    _chmod_private(directory, snapshot.feed_name)
    temporary = target.with_name(target.name + ".part")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    try:
        descriptor = os.open(temporary, flags, _FILE_MODE)
    except FileExistsError:
        # A `.part` left by a stopped build: its name is fixed per snapshot.
        # A plain file is unlinked, never written through (it may share its
        # data with another name), and created anew. A symbolic link
        # is refused, as before.
        if temporary.is_symlink():
            raise
        os.unlink(temporary)
        descriptor = os.open(temporary, flags, _FILE_MODE)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
    os.replace(temporary, target)
    con.execute(
        "INSERT OR REPLACE INTO feed_extracts (snapshot_id, format_version,"
        " content_sha256, local_path, built_at) VALUES (?, ?, ?, ?, ?)",
        [
            snapshot.snapshot_id,
            format_version,
            _sha256(content),
            relative,
            timeutil.to_db(built_at),
        ],
    )


def read_extract(
    con: duckdb.DuckDBPyConnection,
    directory: pathlib.Path,
    snapshot: records.SnapshotRecord,
    *,
    format_version: int,
) -> bytes | None:
    """Reads a snapshot's extract and checks it against its stored hash.

    Args:
        con: An open connection.
        directory: Root directory for snapshot files.
        snapshot: The snapshot.
        format_version: The extract format the caller reads.

    Returns:
        The extract's bytes, or None when there is none of that format.

    Raises:
        SnapshotCorruptError: The file is missing, or its hash differs.
    """
    row = con.execute(
        "SELECT content_sha256, local_path FROM feed_extracts"
        " WHERE snapshot_id = ? AND format_version = ?",
        [snapshot.snapshot_id, format_version],
    ).fetchone()
    if row is None:
        return None
    digest, relative = str(row[0]), str(row[1])
    if relative != f"{snapshot.feed_name.value}/{_extract_name(snapshot)}":
        raise SnapshotCorruptError(
            f"the extract of {snapshot.snapshot_id} has an unexpected path"
        )
    try:
        content = (directory / relative).read_bytes()
    except OSError as error:
        raise SnapshotCorruptError(
            f"the extract of {snapshot.snapshot_id} is missing"
        ) from error
    if _sha256(content) != digest:
        raise SnapshotCorruptError(
            f"the extract of {snapshot.snapshot_id} does not match its hash"
        )
    return content


def snapshot_ids_named_by_runs(
    con: duckdb.DuckDBPyConnection, newest: int | None = None
) -> set[str]:
    """Returns every snapshot ID that a stored evaluation run names.

    Args:
        con: An open connection.
        newest: Only the newest this many runs (by start time, then run
            ID), or None for every run.

    Returns:
        The snapshot IDs, from those runs' `feed_snapshot_ids`.
    """
    if newest is None:
        rows = con.execute(
            "SELECT DISTINCT unnest(feed_snapshot_ids) FROM evaluation_runs"
        ).fetchall()
        return {str(row[0]) for row in rows}
    rows = con.execute(
        "SELECT DISTINCT unnest(feed_snapshot_ids) FROM ("
        " SELECT feed_snapshot_ids FROM evaluation_runs"
        " ORDER BY started_at DESC, run_id DESC LIMIT ?)",
        [newest],
    ).fetchall()
    return {str(row[0]) for row in rows}


def delete_rows(
    con: duckdb.DuckDBPyConnection, snapshot_ids: list[str]
) -> None:
    """Deletes `feed_snapshots` rows and their extracts, in one transaction.

    The files are not touched: the caller removes them after the rows are
    gone, so a row never names a file that was already deleted.

    Args:
        con: An open connection, not inside a transaction.
        snapshot_ids: The rows to delete.
    """
    if not snapshot_ids:
        return
    con.execute("BEGIN TRANSACTION")
    try:
        for table in ("feed_extracts", "feed_snapshots"):
            con.executemany(
                f"DELETE FROM {table} WHERE snapshot_id = ?",  # nosec B608
                [[snapshot_id] for snapshot_id in snapshot_ids],
            )
    except duckdb.Error:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


def remove_snapshot_file(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Deletes a snapshot's file, through a handle on the real feed folder.

    Only a file directly in the feed's own folder, named by the snapshot's
    recorded path, is deleted; nothing is followed through a symbolic link,
    and a feed folder that is a link is left alone. When the recorded path
    is not of that form (a database edited by hand), the files of the feed's
    own folder named `<snapshot ID>.<extension>` are deleted instead, so the
    row's own file is not left behind.

    Args:
        directory: Root directory for snapshot files.
        snapshot: The snapshot whose row was deleted.

    Returns:
        The size of the deleted file in bytes, or None when there was no
        file to delete (already missing, not a regular file, a linked feed
        folder, or a path outside the feed's folder).
    """
    folder, _, name = snapshot.local_path.partition("/")
    if folder != snapshot.feed_name.value or not name or "/" in name:
        return _unlink_own_files(directory, snapshot)
    return _unlink_in_feed(directory, snapshot.feed_name, name)


def remove_extract_file(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Deletes a snapshot's extract, as `remove_snapshot_file` does.

    Args:
        directory: Root directory for snapshot files.
        snapshot: The snapshot whose row was deleted.

    Returns:
        The size of the deleted extract in bytes, or None when there was
        none to delete.
    """
    return _unlink_in_feed(
        directory, snapshot.feed_name, _extract_name(snapshot)
    )


def snapshot_file_size(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Returns a snapshot's file size in bytes without deleting it.

    Mirrors `remove_snapshot_file`'s folder, link, and fallback rules.

    Args:
        directory: Root directory for snapshot files.
        snapshot: The snapshot whose file size is measured.

    Returns:
        The size in bytes, or None when missing, not a regular file, or
        blocked by a linked folder.
    """
    folder, _, name = snapshot.local_path.partition("/")
    if folder != snapshot.feed_name.value or not name or "/" in name:
        return _own_files_size(directory, snapshot)
    return _stat_in_feed(directory, snapshot.feed_name, name)


def extract_file_size(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Returns a snapshot's extract size in bytes without deleting it.

    Args:
        directory: Root directory for snapshot files.
        snapshot: The snapshot whose extract size is measured.

    Returns:
        The size in bytes, or None when absent or blocked by a linked folder.
    """
    return _stat_in_feed(directory, snapshot.feed_name, _extract_name(snapshot))


def _own_files_size(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Sums regular files in a feed folder matching `<snapshot_id>.<ext>`."""
    own = re.compile(re.escape(snapshot.snapshot_id) + r"\.[A-Za-z0-9]+")
    try:
        with _folder(directory, snapshot.feed_name) as held:
            if held is None:
                return None
            names = [n for n in os.listdir(held) if own.fullmatch(n)]
            total = 0
            matched = False
            for name in names:
                st = _lstat_in_held(held, name)
                if st is not None:
                    total += st.st_size
                    matched = True
            return total if matched else None
    except _Linked:
        return None


def _stat_in_feed(
    directory: pathlib.Path, feed_name: enums.FeedName, name: str
) -> int | None:
    """Returns the size of one regular file in a feed folder, or None."""
    try:
        with _folder(directory, feed_name) as held:
            if held is None:
                return None
            st = _lstat_in_held(held, name)
            return st.st_size if st is not None else None
    except _Linked:
        return None


def _lstat_in_held(held: int, name: str) -> os.stat_result | None:
    """Stats `name` relative to open dir fd
    `held` without following symlinks."""
    try:
        st = os.stat(name, dir_fd=held, follow_symlinks=False)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    return st


def _unlink_own_files(
    directory: pathlib.Path, snapshot: records.SnapshotRecord
) -> int | None:
    """Deletes the files of a feed's folder named for one snapshot's ID.

    A file is the snapshot's own when its name is the ID, a dot and an
    extension of letters and digits, so another snapshot's file (whose ID
    only starts with this one) and a name with a second dot are never matched.

    Returns:
        The size of what was deleted, or None when there was no such file or
        the feed folder is a link.
    """
    own = re.compile(re.escape(snapshot.snapshot_id) + r"\.[A-Za-z0-9]+")
    try:
        with _folder(directory, snapshot.feed_name) as held:
            if held is None:
                return None
            names = [n for n in os.listdir(held) if own.fullmatch(n)]
    except _Linked as linked:
        _warn_linked(snapshot.feed_name, linked)
        return None
    sizes = [_unlink_in_feed(directory, snapshot.feed_name, n) for n in names]
    deleted = [size for size in sizes if size is not None]
    return sum(deleted) if deleted else None


def _unlink_in_feed(
    directory: pathlib.Path, feed_name: enums.FeedName, name: str
) -> int | None:
    """Deletes one regular file directly in a feed's real folder.

    Returns:
        Its size, or None when it is missing, not a regular file, or the
        feed folder is a link.
    """
    try:
        with _folder(directory, feed_name) as held:
            if held is None:
                return None
            try:
                found = os.stat(name, dir_fd=held, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if not stat.S_ISREG(found.st_mode):
                return None
            os.unlink(name, dir_fd=held)
            return found.st_size
    except _Linked as linked:
        _warn_linked(feed_name, linked)
        return None
