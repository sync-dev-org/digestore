"""Store streams under their content hashes without exposing partial files."""

import dataclasses
import hashlib
import io
import os
import re
import stat
import sys
import time
from pathlib import Path

import pytest

import digestore


def _stored_path(root: Path, data: bytes) -> Path:
    key = hashlib.sha256(data).hexdigest()
    return root / key[:2] / key


@pytest.mark.req("SP-DIGESTORE-4")
@pytest.mark.req("SP-DIGESTORE-5")
@pytest.mark.req("SP-DIGESTORE-6")
@pytest.mark.req("SP-DIGESTORE-9")
@pytest.mark.parametrize("data", [b"", b"stored bytes\x00\xff", bytes(range(256)) * 8192])
@pytest.mark.parametrize("path_as_text", [False, True])
def test_put_returns_hash_and_size_and_creates_layout(tmp_path, data, path_as_text):
    """Putting a stream creates its complete file under the hash and returns hash and byte count."""
    root = tmp_path / "new" / "store"
    store = digestore.Store(str(root) if path_as_text else root)
    assert not root.exists()
    stream = io.BytesIO(data)

    result = store.put(stream)

    assert isinstance(result, digestore.PutResult)
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.size == len(data)
    assert _stored_path(root, data).read_bytes() == data
    assert not stream.closed
    assert list((root / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-9")
def test_put_result_is_immutable(tmp_path):
    """The returned hash and size cannot be changed after a successful put."""
    result = digestore.Store(tmp_path).put(io.BytesIO(b"bytes"))
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.size = 42


@pytest.mark.req("SP-DIGESTORE-9")
@pytest.mark.req("SP-DIGESTORE-10")
def test_put_reads_short_chunks_and_hides_file_until_complete(tmp_path):
    """A nonseekable stream is read in bounded chunks while its final path remains absent."""
    data = bytes(range(256)) * 1024
    target = _stored_path(tmp_path, data)

    class Stream:
        offset = 0
        calls = 0

        def read(self, size):
            assert size > 0
            assert not target.exists()
            assert len(list((tmp_path / "tmp").iterdir())) == 1
            self.calls += 1
            chunk = data[self.offset : self.offset + min(size, 8191)]
            self.offset += len(chunk)
            return chunk

    stream = Stream()
    result = digestore.Store(tmp_path).put(stream)
    assert stream.calls > 2
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.size == len(data)
    assert target.read_bytes() == data


@pytest.mark.req("SP-DIGESTORE-10")
def test_put_temporary_name_records_creation_time(tmp_path):
    """The in-progress file's name records when it was created for later pruning."""
    started = time.time_ns()

    class Stream(io.BytesIO):
        def read(self, size):
            temporary = list((tmp_path / "tmp").iterdir())
            assert len(temporary) == 1
            match = re.fullmatch(r"put-([0-9]+)-[a-zA-Z0-9_-]+", temporary[0].name)
            assert match is not None
            assert started <= int(match[1]) <= time.time_ns()
            return super().read(size)

    digestore.Store(tmp_path).put(Stream(b"dated temporary bytes"))
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-9")
def test_put_accepts_expected_hash_and_leaves_stream_open(tmp_path):
    """A stream matching the expected hash is stored and returned without being closed."""
    data = b"expected bytes"
    expected = hashlib.sha256(data).hexdigest()
    stream = io.BytesIO(data)

    result = digestore.Store(tmp_path).put(stream, expected=expected)

    assert result == digestore.PutResult(sha256=expected, size=len(data))
    assert _stored_path(tmp_path, data).read_bytes() == data
    assert list((tmp_path / "tmp").iterdir()) == []
    assert not stream.closed


@pytest.mark.req("SP-DIGESTORE-9")
@pytest.mark.parametrize("already_stored", [False, True])
def test_put_mismatch_removes_temporary_bytes_and_preserves_existing_content(
    tmp_path, already_stored
):
    """A hash mismatch leaves no new content and preserves any identical stored file."""
    store = digestore.Store(tmp_path)
    data = b"unexpected bytes"
    target = _stored_path(tmp_path, data)
    if already_stored:
        store.put(io.BytesIO(data))
        before = target.stat()
    stream = io.BytesIO(data)
    expected = "0" * 64

    with pytest.raises(digestore.DigestMismatchError) as caught:
        store.put(stream, expected=expected)

    assert isinstance(caught.value, ValueError)
    assert caught.value.expected == expected
    assert caught.value.actual == hashlib.sha256(data).hexdigest()
    assert not stream.closed
    assert list((tmp_path / "tmp").iterdir()) == []
    stored = {path for path in tmp_path.rglob("*") if path.is_file()}
    if already_stored:
        assert stored == {target}
        assert target.read_bytes() == data
        after = target.stat()
        assert (after.st_ino, after.st_mtime_ns, after.st_mode) == (
            before.st_ino,
            before.st_mtime_ns,
            before.st_mode,
        )
    else:
        assert stored == set()


@pytest.mark.req("SP-DIGESTORE-9")
@pytest.mark.parametrize(
    "expected", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "a" * 63 + "\n", 42, b"a" * 64]
)
def test_invalid_expected_is_rejected_before_reading_stream_or_touching_store(tmp_path, expected):
    """Malformed expected hashes fail before reading the stream or accessing the filesystem."""
    root = tmp_path / "blocked"
    root.write_bytes(b"not a store directory")

    class Stream:
        def read(self, size):
            pytest.fail("an invalid expected hash must not read the stream")

    with pytest.raises(ValueError):
        digestore.Store(root).put(Stream(), expected=expected)
    assert root.read_bytes() == b"not a store directory"
    assert list(tmp_path.iterdir()) == [root]


@pytest.mark.req("SP-DIGESTORE-8")
@pytest.mark.req("SP-DIGESTORE-11")
def test_duplicate_put_preserves_existing_file(tmp_path):
    """Putting identical bytes twice preserves the existing file and leaves no temporary file."""
    store = digestore.Store(tmp_path)
    data = b"same bytes"
    first = store.put(io.BytesIO(data))
    target = _stored_path(tmp_path, data)
    os.utime(target, ns=(1_000_000_000, 1_000_000_000))
    before = target.stat()

    second = store.put(io.BytesIO(data))

    after = target.stat()
    assert second == first
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert target.read_bytes() == data
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-13")
@pytest.mark.parametrize("error_type", [OSError, KeyboardInterrupt])
def test_interrupted_stream_propagates_error_and_removes_partial_file(tmp_path, error_type):
    """A failed stream propagates its exception and leaves no stored or temporary bytes."""
    error = error_type("stream interrupted")

    class Stream:
        calls = 0

        def read(self, size):
            self.calls += 1
            if self.calls == 1:
                return b"partial bytes"
            raise error

    with pytest.raises(error_type) as caught:
        digestore.Store(tmp_path).put(Stream())
    assert caught.value is error
    assert list(tmp_path.rglob("*")) == [tmp_path / "tmp"]
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-13")
def test_failed_publication_removes_temporary_file(tmp_path):
    """A filesystem error while publishing bytes propagates and removes the temporary file."""
    data = b"blocked destination"
    target = _stored_path(tmp_path, data)
    target.parent.write_bytes(b"a file blocks the destination directory")

    with pytest.raises(OSError):
        digestore.Store(tmp_path).put(io.BytesIO(data))

    assert target.parent.read_bytes() == b"a file blocks the destination directory"
    assert list((tmp_path / "tmp").iterdir()) == []


@pytest.mark.req("SP-DIGESTORE-14")
@pytest.mark.skipif(sys.platform != "win32", reason="Windows file attributes are required")
def test_published_file_has_no_windows_read_only_attribute(tmp_path):
    """Newly stored content on Windows has no read-only attribute."""
    data = b"Windows content"
    digestore.Store(tmp_path).put(io.BytesIO(data))
    assert not _stored_path(tmp_path, data).stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY


@pytest.mark.req("SP-DIGESTORE-4")
@pytest.mark.req("SP-DIGESTORE-14")
@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits are required")
def test_published_file_is_readable_by_owner_group_and_others(tmp_path):
    """Stored content permits every user to read it and permits no user to write it."""
    data = b"shared read-only content"
    digestore.Store(tmp_path).put(io.BytesIO(data))

    assert stat.S_IMODE(_stored_path(tmp_path, data).stat().st_mode) == 0o444
