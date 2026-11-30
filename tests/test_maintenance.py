"""Prune expired temporary names and enumerate stored content keys."""

import hashlib
import io
import os
import stat
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest

import digestore


@pytest.mark.req("SP-DIGESTORE-36")
def test_prune_uses_creation_time_in_names_and_preserves_content(tmp_path):
    """Pruning removes old put and loan names, regardless of mtime, and preserves content."""
    store = digestore.Store(tmp_path)
    data = b"permanent stored content"
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    before = target.stat()
    temporary = tmp_path / "tmp"
    now = time.time_ns()
    old = now - 3_600_000_000_000
    recent = now + 3_600_000_000_000
    old_names = {temporary / f"put-{old}-abc_123", temporary / f"lend-{old}-a1b2c3.tar.gz"}
    recent_names = {temporary / f"put-{recent}-abc_123", temporary / f"lend-{recent}-a1b2c3.png"}
    unrelated = {
        temporary / "other-file",
        temporary / f"put-{old}-",
        temporary / "put-not-a-time-abc123",
        temporary / "lend--1-abc123.png",
        temporary / f"put-{old}-abc123.png",
        temporary / f"lend-{old}-abc123 trailing",
    }
    for path in old_names | recent_names | unrelated:
        path.write_bytes(b"temporary content")
        stamp = recent if path in old_names else old
        os.utime(path, ns=(stamp, stamp))
    ignored_directory = temporary / f"put-{old}-directory"
    ignored_directory.mkdir()
    (ignored_directory / "child").write_bytes(b"not a temporary file")

    assert store.prune(timedelta(minutes=30)) == 2

    assert not any(path.exists() for path in old_names)
    assert {path for path in temporary.iterdir()} == recent_names | unrelated | {ignored_directory}
    assert target.read_bytes() == data
    after = target.stat()
    assert (after.st_ino, after.st_mtime_ns, after.st_mode) == (
        before.st_ino,
        before.st_mtime_ns,
        before.st_mode,
    )
    assert store.prune(timedelta(minutes=30)) == 0


@pytest.mark.req("SP-DIGESTORE-36")
def test_prune_preserves_names_at_or_after_the_cutoff(tmp_path, monkeypatch):
    """Only creation timestamps strictly before the cutoff are pruned, with nanosecond precision."""
    now = 1_700_000_000_000_000_000
    cutoff = now - 1_000
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    paths = [temporary / f"put-{cutoff + offset}-abc123" for offset in (-1, 0, 1)]
    for path in paths:
        path.write_bytes(b"temporary content")
    monkeypatch.setattr(time, "time_ns", lambda: now)

    assert digestore.Store(tmp_path).prune(timedelta(microseconds=1)) == 1
    assert not paths[0].exists()
    assert paths[1].exists()
    assert paths[2].exists()


@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.req("SP-DIGESTORE-36")
def test_prune_keeps_new_borrowed_name_for_old_content(tmp_path):
    """Pruning preserves a new loan even when its hard-linked content has an old mtime."""
    store = digestore.Store(tmp_path)
    data = b"old content borrowed now"
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    os.utime(target, ns=(1_000_000_000, 1_000_000_000))

    with store.materialize(key) as path:
        assert path.stat().st_mtime_ns == target.stat().st_mtime_ns == 1_000_000_000
        assert store.prune(timedelta(minutes=30)) == 0
        assert path.read_bytes() == data

    assert not path.exists()
    assert target.read_bytes() == data


@pytest.mark.req("SP-DIGESTORE-36")
@pytest.mark.parametrize("has_root", [False, True])
def test_prune_without_temporary_directory_removes_nothing(tmp_path, has_root):
    """Pruning a store without temporary files returns zero without creating directories."""
    root = tmp_path / "store"
    if has_root:
        root.mkdir()

    assert digestore.Store(root).prune(timedelta(days=1)) == 0
    assert root.exists() is has_root
    assert not (root / "tmp").exists()


@pytest.mark.req("SP-DIGESTORE-36")
@pytest.mark.skipif(sys.platform != "win32", reason="Windows read-only attributes are required")
def test_prune_removes_old_windows_read_only_temporary_files(tmp_path):
    """Pruning clears legacy read-only attributes before deleting expired Windows files."""
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    paths = [temporary / "put-1000000000-abc123", temporary / "lend-1000000000-def456.png"]
    for path in paths:
        path.write_bytes(b"legacy temporary content")
        path.chmod(stat.S_IREAD)
        assert path.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY

    assert digestore.Store(tmp_path).prune(timedelta(days=1)) == 2
    assert not any(path.exists() for path in paths)


@pytest.mark.req("SP-DIGESTORE-36")
@pytest.mark.skipif(sys.platform != "win32", reason="Windows open-file deletion rules are required")
def test_prune_keeps_open_windows_loan_and_removes_other_expired_names(tmp_path):
    """An open Windows loan is left behind while other expired names are removed and counted."""
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    locked = temporary / "lend-1000000000-abc123.png"
    removable = temporary / "put-1000000000-def456"
    locked.write_bytes(b"content held by a reader")
    removable.write_bytes(b"expired temporary content")

    with locked.open("rb") as reader:
        assert digestore.Store(tmp_path).prune(timedelta(days=1)) == 1
        assert locked.exists()
        assert reader.read() == b"content held by a reader"
        assert not removable.exists()

    assert list(temporary.iterdir()) == [locked]


@pytest.mark.req("SP-DIGESTORE-36")
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission errors are required")
def test_prune_propagates_posix_permission_errors(tmp_path, monkeypatch):
    """A POSIX permission error is reported to the caller and leaves the expired file in place."""
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    blocked = temporary / "put-1000000000-abc123"
    blocked.write_bytes(b"expired content")
    real_unlink = Path.unlink
    failure = PermissionError("deleting this file is not permitted")

    def unlink(path, *args, **kwargs):
        if path == blocked:
            raise failure
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlink)

    with pytest.raises(PermissionError) as caught:
        digestore.Store(tmp_path).prune(timedelta(days=1))

    assert caught.value is failure
    assert blocked.read_bytes() == b"expired content"


@pytest.mark.req("SP-DIGESTORE-37")
def test_keys_yields_each_stored_key_once_and_ignores_other_files(tmp_path):
    """Enumeration returns each stored key once and ignores temporary and malformed layout names."""
    store = digestore.Store(tmp_path)
    payloads = [b"", b"first", b"second", b"first"]
    expected = {store.put(io.BytesIO(data)).sha256 for data in payloads}
    first = hashlib.sha256(b"first").hexdigest()
    bucket = tmp_path / first[:2]
    foreign_key = first[:2] + "0" * 62
    (bucket / foreign_key).write_bytes(b"another valid layout file")
    expected.add(foreign_key)
    invalid_files = [
        tmp_path / "tmp" / ("a" * 64),
        tmp_path / ("b" * 64),
        bucket / ("f" * 64),
        bucket / (first[:2].upper() + "C" * 62),
        bucket / (first + "a"),
        bucket / first[:-1],
        bucket / (first[:2] + "g" * 62),
    ]
    for path in invalid_files:
        path.write_bytes(b"not a stored key")
    for directory, name in [("a", "a" * 64), ("aaa", "a" * 64), ("AB", "ab" + "a" * 62)]:
        parent = tmp_path / directory
        parent.mkdir()
        (parent / name).write_bytes(b"invalid bucket")
    (tmp_path / "01").write_bytes(b"a file cannot be a bucket")
    (bucket / (first[:2] + "1" * 62)).mkdir()

    iterator = store.keys()
    assert iter(iterator) is iterator
    actual = list(iterator)

    assert len(actual) == len(expected)
    assert set(actual) == expected


@pytest.mark.req("SP-DIGESTORE-37")
@pytest.mark.parametrize("has_root", [False, True])
def test_keys_of_empty_or_absent_store_yields_nothing(tmp_path, has_root):
    """An empty or absent store has no keys and enumeration creates no directories."""
    root = tmp_path / "store"
    if has_root:
        root.mkdir()

    assert list(digestore.Store(root).keys()) == []
    assert root.exists() is has_root
