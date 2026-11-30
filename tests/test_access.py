"""Read, inspect, verify, delete, and borrow stored content."""

import hashlib
import io
import os
import re
import shutil
import stat
import sys
import time
from pathlib import Path

import pytest

import digestore


@pytest.mark.req("SP-DIGESTORE-6")
@pytest.mark.req("SP-DIGESTORE-16")
@pytest.mark.req("SP-DIGESTORE-17")
def test_stores_with_same_directory_share_content(tmp_path):
    """Stores configured with the same directory can read and find one another's content."""
    first = digestore.Store(tmp_path)
    second = digestore.Store(str(tmp_path))
    data = b"shared content\x00\xff"
    result = first.put(io.BytesIO(data))

    assert second.exists(result.sha256) is True
    with second.open(result.sha256) as content:
        assert content.read() == data
        assert content.seek(0) == 0
        assert content.read(1) == data[:1]
    assert content.closed


@pytest.mark.req("SP-DIGESTORE-16")
@pytest.mark.req("SP-DIGESTORE-18")
@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("operation", ["open", "verify", "materialize"])
def test_missing_content_raises_not_found_without_creating_store(tmp_path, operation):
    """Reading or borrowing a missing key raises a lookup error before entering a borrowed block."""
    root = tmp_path / "absent"
    store = digestore.Store(root)
    assert issubclass(digestore.NotFoundError, LookupError)
    with pytest.raises(digestore.NotFoundError):
        if operation == "materialize":
            with store.materialize("0" * 64):
                pytest.fail("missing content must not enter the block")
        else:
            getattr(store, operation)("0" * 64)
    assert not root.exists()


@pytest.mark.req("SP-DIGESTORE-17")
@pytest.mark.req("SP-DIGESTORE-19")
@pytest.mark.parametrize("operation", ["exists", "delete"])
def test_missing_content_returns_false_without_creating_store(tmp_path, operation):
    """Checking or deleting an absent key returns false and leaves the store absent."""
    root = tmp_path / "absent"
    assert getattr(digestore.Store(root), operation)("0" * 64) is False
    assert not root.exists()


@pytest.mark.req("SP-DIGESTORE-5")
@pytest.mark.req("SP-DIGESTORE-7")
@pytest.mark.parametrize("operation", ["open", "exists", "verify", "delete", "materialize"])
@pytest.mark.parametrize(
    "key",
    [
        pytest.param("A" * 64, id="uppercase"),
        pytest.param("sha256:" + "a" * 64, id="prefix"),
        pytest.param("a" * 63, id="short"),
        pytest.param("a" * 65, id="long"),
        pytest.param("g" * 64, id="nonhex"),
        pytest.param("../" + "a" * 61, id="parent"),
        pytest.param("a" * 63 + "/", id="slash"),
        pytest.param("a" * 63 + "\\", id="backslash"),
        pytest.param("a" * 63 + "\n", id="newline"),
        pytest.param("ａ" * 64, id="unicode"),
    ],
)
def test_invalid_key_is_rejected_before_accessing_store(tmp_path, operation, key):
    """Every key operation rejects malformed hashes before accessing the store's files."""
    root = tmp_path / "blocked"
    original = b"this file is not a store directory"
    root.write_bytes(original)
    store = digestore.Store(root)

    with pytest.raises(ValueError):
        if operation == "materialize":
            with store.materialize(key):
                pytest.fail("an invalid key must not enter the block")
        else:
            getattr(store, operation)(key)
    assert root.read_bytes() == original
    assert list(tmp_path.iterdir()) == [root]


@pytest.mark.req("SP-DIGESTORE-18")
@pytest.mark.parametrize("data", [b"", b"valid bytes" * 262144], ids=["empty", "large"])
def test_verify_rehashes_without_changing_or_deleting_content(tmp_path, data):
    """Verification accepts intact bytes and reports altered bytes without changing either file."""
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    assert store.verify(key) is True
    assert target.read_bytes() == data

    target.chmod(stat.S_IREAD | stat.S_IWRITE)
    altered = b"different bytes"
    target.write_bytes(altered)
    before = target.stat()
    assert store.verify(key) is False
    after = target.stat()
    assert target.read_bytes() == altered
    assert (after.st_ino, after.st_mtime_ns, after.st_size) == (
        before.st_ino,
        before.st_mtime_ns,
        before.st_size,
    )


@pytest.mark.req("SP-DIGESTORE-14")
@pytest.mark.req("SP-DIGESTORE-19")
def test_delete_removes_read_only_content_and_reports_absence(tmp_path):
    """Deleting stored read-only bytes removes the file and a second delete returns false."""
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(b"delete these bytes")).sha256
    target = tmp_path / key[:2] / key
    target.chmod(stat.S_IREAD)
    assert target.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) == 0

    assert store.delete(key) is True
    assert not target.exists()
    assert store.exists(key) is False
    assert store.delete(key) is False


@pytest.mark.req("SP-DIGESTORE-15")
@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("block_fails", [False, True])
def test_materialize_lends_separate_hard_link_and_removes_it_after_block(tmp_path, block_fails):
    """Borrowed names share stored bytes and are removed even when the caller's block fails."""
    data = b"borrow these bytes"
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    before = set(tmp_path.rglob("*"))
    failure = RuntimeError("the caller's block failed")
    started = time.time_ns()
    borrowed = None

    def borrow():
        nonlocal borrowed
        with store.materialize(key) as path:
            borrowed = path
            assert isinstance(path, Path)
            assert path != target
            assert path.parent == tmp_path / "tmp"
            match = re.fullmatch(r"lend-([0-9]+)-[a-zA-Z0-9_-]+", path.name)
            assert match is not None
            assert started <= int(match[1]) <= time.time_ns()
            assert path.read_bytes() == data
            assert path.stat().st_ino == target.stat().st_ino
            assert set(tmp_path.rglob("*")) == before | {path}
            if block_fails:
                raise failure

    if block_fails:
        with pytest.raises(RuntimeError) as caught:
            borrow()
        assert caught.value is failure
    else:
        borrow()
    assert borrowed is not None
    assert not borrowed.exists()
    assert target.read_bytes() == data
    assert set(tmp_path.rglob("*")) == before
    assert hashlib.sha256(data).hexdigest() == key


@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("suffix", [".png", ".tar.gz"])
def test_materialize_appends_suffix_to_borrowed_name(tmp_path, suffix):
    """A requested extension is appended to the borrowed name and removed with that name."""
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(b"image bytes")).sha256

    with store.materialize(key, suffix=suffix) as path:
        assert path.name.endswith(suffix)
        assert path.parent == tmp_path / "tmp"
        assert path.read_bytes() == b"image bytes"

    assert not path.exists()
    assert store.exists(key)


@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("suffix", ["", "png", "../png", ".a/b", ".a\\b", ".a\0b", 42, b".png"])
def test_invalid_suffix_is_rejected_before_accessing_store(tmp_path, suffix):
    """Malformed extensions fail before any access to the store's files."""
    root = tmp_path / "blocked"
    root.write_bytes(b"not a store directory")

    with pytest.raises(ValueError), digestore.Store(root).materialize("0" * 64, suffix=suffix):
        pytest.fail("an invalid suffix must not enter the block")

    assert root.read_bytes() == b"not a store directory"
    assert list(tmp_path.iterdir()) == [root]


@pytest.mark.req("SP-DIGESTORE-20")
def test_materialize_copies_when_filesystem_rejects_hard_links(tmp_path, monkeypatch):
    """A filesystem without hard links lends a separate copy and removes it after use."""
    store = digestore.Store(tmp_path)
    data = b"content on a filesystem without hard links"
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    attempts = []

    def reject_link(source, destination):
        attempts.append((source, destination))
        raise OSError("hard links are unavailable")

    monkeypatch.setattr(os, "link", reject_link)
    with store.materialize(key, suffix=".bin") as path:
        assert attempts == [(target, path)]
        assert path.parent == tmp_path / "tmp"
        assert path.name.endswith(".bin")
        assert path.read_bytes() == data
        assert path.stat().st_ino != target.stat().st_ino

    assert not path.exists()
    assert target.read_bytes() == data


@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("missing_during", ["link", "copy"])
def test_materialize_reports_not_found_if_content_disappears_before_lending(
    tmp_path, monkeypatch, missing_during
):
    """Content deleted after the existence check raises NotFoundError without leaving a loan."""
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(b"content deleted before lending")).sha256
    target = tmp_path / key[:2] / key
    real_link = os.link
    real_copyfile = shutil.copyfile
    copies = []

    def link(source, destination):
        if missing_during == "copy":
            raise OSError("hard links are unavailable")
        assert source == target
        assert store.delete(key)
        return real_link(source, destination)

    def copyfile(source, destination):
        copies.append((source, destination))
        if missing_during == "copy":
            assert source == target
            assert store.delete(key)
        return real_copyfile(source, destination)

    monkeypatch.setattr(os, "link", link)
    monkeypatch.setattr(shutil, "copyfile", copyfile)

    with pytest.raises(digestore.NotFoundError), store.materialize(key):
        pytest.fail("missing content must not enter the block")

    assert len(copies) == (1 if missing_during == "copy" else 0)
    assert not store.exists(key)
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-19")
@pytest.mark.req("SP-DIGESTORE-20")
def test_borrowed_content_remains_readable_after_deleting_stored_key(tmp_path):
    """Deleting stored content leaves an active borrowed name usable until the block exits."""
    store = digestore.Store(tmp_path)
    data = b"content being read"
    key = store.put(io.BytesIO(data)).sha256

    with store.materialize(key) as first:
        with store.materialize(key) as second:
            assert first != second
            assert store.delete(key)
            assert not store.exists(key)
            assert first.read_bytes() == second.read_bytes() == data
        assert not second.exists()
        assert first.read_bytes() == data

    assert not first.exists()


@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.skipif(sys.platform != "win32", reason="Windows open-file deletion rules are required")
def test_windows_open_borrowed_file_is_left_with_warning_after_retrying(tmp_path):
    """An open borrowed file on Windows remains with a warning after a second of delete retries."""
    store = digestore.Store(tmp_path)
    data = b"an external reader holds the borrowed file open"
    key = store.put(io.BytesIO(data)).sha256
    held = None
    try:
        with pytest.warns(RuntimeWarning), store.materialize(key) as path:
            held = path.open("rb")
            cleanup_started = time.monotonic()

        assert time.monotonic() - cleanup_started >= 0.9
        assert path.exists()
        assert held.read() == data
        assert store.exists(key)
    finally:
        if held is not None:
            held.close()

    path.unlink()
