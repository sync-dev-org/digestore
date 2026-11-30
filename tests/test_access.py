"""Read, inspect, verify, delete, and borrow stored content."""

import hashlib
import io
import stat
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
    assert target.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) == 0

    assert store.delete(key) is True
    assert not target.exists()
    assert store.exists(key) is False
    assert store.delete(key) is False


@pytest.mark.req("SP-DIGESTORE-15")
@pytest.mark.req("SP-DIGESTORE-20")
@pytest.mark.parametrize("block_fails", [False, True])
def test_materialize_lends_original_path_without_copying_or_deleting(tmp_path, block_fails):
    """Borrowing content exposes its original local path and keeps the file after the block."""
    data = b"borrow these bytes"
    store = digestore.Store(tmp_path)
    key = store.put(io.BytesIO(data)).sha256
    target = tmp_path / key[:2] / key
    before = set(tmp_path.rglob("*"))
    failure = RuntimeError("the caller's block failed")

    def borrow():
        with store.materialize(key) as path:
            assert isinstance(path, Path)
            assert path == target
            assert path.read_bytes() == data
            assert set(tmp_path.rglob("*")) == before
            if block_fails:
                raise failure

    if block_fails:
        with pytest.raises(RuntimeError) as caught:
            borrow()
        assert caught.value is failure
    else:
        borrow()
    assert target.read_bytes() == data
    assert set(tmp_path.rglob("*")) == before
    assert hashlib.sha256(data).hexdigest() == key
