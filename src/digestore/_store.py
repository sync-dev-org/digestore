"""Local storage of complete, immutable content files."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import tempfile
import time
import uuid
import warnings
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import BinaryIO, Protocol

if os.name != "nt":
    import fcntl

_CHUNK_SIZE = 1024 * 1024
_READ_BITS = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
_KEY = re.compile(r"[0-9a-f]{64}")
_BUCKET = re.compile(r"[0-9a-f]{2}")
_TEMPORARY_NAME = re.compile(
    r"(?P<kind>put|lend)-(?P<created>[0-9]+)-[a-zA-Z0-9_-]+(?P<suffix>\.[^/\\\x00]*)?"
)


class _BinaryReader(Protocol):
    def read(self, size: int, /) -> bytes: ...


@dataclass(frozen=True)
class PutResult:
    """The sha256 key and byte count of a stored stream."""

    sha256: str
    size: int


class NotFoundError(LookupError):
    """The requested key has no file in the store."""


class DigestMismatchError(ValueError):
    """The stream's sha256 differs from its expected hash."""

    def __init__(self, expected: str, actual: str) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"expected sha256 {expected}, got {actual}")


def _validate_key(key: str) -> None:
    if not isinstance(key, str) or _KEY.fullmatch(key) is None:
        raise ValueError("key must contain exactly 64 lowercase hexadecimal characters")


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _make_directory(path: Path) -> None:
    """Persist new directories and their links from existing ancestors."""
    if not path.is_dir():
        _make_directory(path.parent)
        path.mkdir(exist_ok=True)
    _sync_directory(path.parent)


def _unlink(path: Path) -> bool:
    try:
        if os.name == "nt":
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        path.unlink()
    except FileNotFoundError:
        return False
    return True


def _remove_borrowed_name(path: Path) -> None:
    deadline = time.monotonic() + 1.0
    while True:
        try:
            _unlink(path)
            return
        except PermissionError:
            if os.name != "nt":
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                warnings.warn(
                    f"could not remove borrowed file {path}; it remains for later pruning",
                    RuntimeWarning,
                    stacklevel=3,
                )
                return
            time.sleep(min(0.1, remaining))


def _publish(temporary: Path, target: Path) -> None:
    _make_directory(target.parent)
    directory_fd = None
    try:
        if os.name != "nt":
            directory_fd = os.open(target.parent, os.O_RDONLY)
            # Separate opens contend across both threads and processes.
            fcntl.flock(directory_fd, fcntl.LOCK_EX)
        if target.exists():
            return
        published = False
        try:
            try:
                os.rename(temporary, target)
            except FileExistsError:
                if os.name == "nt":
                    return
                raise
            published = True
            if directory_fd is not None:
                os.fsync(directory_fd)
        except BaseException:
            if published:
                _unlink(target)
            raise
    finally:
        if directory_fd is not None:
            # Closing the descriptor also releases its advisory lock.
            os.close(directory_fd)


class Store:
    """A local directory holding files under their sha256 keys."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self._root = Path(path)

    def _path(self, key: str) -> Path:
        _validate_key(key)
        return self._root / key[:2] / key

    def put(self, stream: _BinaryReader, expected: str | None = None) -> PutResult:
        """Store a stream, checking an optional expected sha256 without closing it."""
        if expected is not None:
            _validate_key(expected)
        temporary_directory = self._root / "tmp"
        _make_directory(temporary_directory)
        fd, name = tempfile.mkstemp(dir=temporary_directory, prefix=f"put-{time.time_ns()}-")
        temporary = Path(name)
        try:
            digest = hashlib.sha256()
            size = 0
            with os.fdopen(fd, "wb") as destination:
                while chunk := stream.read(_CHUNK_SIZE):
                    destination.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                destination.flush()
                if os.name != "nt":
                    os.chmod(temporary, _READ_BITS)
                os.fsync(destination.fileno())
            key = digest.hexdigest()
            if expected is not None and key != expected:
                raise DigestMismatchError(expected, key)
            _publish(temporary, self._root / key[:2] / key)
        except BaseException:
            _unlink(temporary)
            raise
        _unlink(temporary)
        return PutResult(sha256=key, size=size)

    def open(self, key: str) -> BinaryIO:
        """Open the stored content for binary reading, or raise NotFoundError."""
        path = self._path(key)
        try:
            return path.open("rb")
        except FileNotFoundError as error:
            raise NotFoundError(key) from error

    def exists(self, key: str) -> bool:
        """Return whether the key has a file in the store."""
        return self._path(key).is_file()

    def verify(self, key: str) -> bool:
        """Rehash the file and report whether its content still matches its key."""
        digest = hashlib.sha256()
        with self.open(key) as content:
            while chunk := content.read(_CHUNK_SIZE):
                digest.update(chunk)
        return digest.hexdigest() == key

    def delete(self, key: str) -> bool:
        """Delete the file if present and return whether a file was removed."""
        return _unlink(self._path(key))

    def prune(self, older_than: timedelta) -> int:
        """Remove expired temporary files by their named creation times and return a count."""
        cutoff = time.time_ns() - (older_than // timedelta(microseconds=1)) * 1000
        try:
            entries = os.scandir(self._root / "tmp")
        except FileNotFoundError:
            return 0
        removed = 0
        with entries:
            for entry in entries:
                match = _TEMPORARY_NAME.fullmatch(entry.name)
                if match is None or (match["kind"] == "put" and match["suffix"] is not None):
                    continue
                if int(match["created"]) >= cutoff or not entry.is_file():
                    continue
                try:
                    if _unlink(Path(entry.path)):
                        removed += 1
                except PermissionError:
                    if os.name != "nt":
                        raise
        return removed

    def keys(self) -> Iterator[str]:
        """Yield file names matching the sha256 layout without creating the store."""
        try:
            buckets = os.scandir(self._root)
        except FileNotFoundError:
            return
        with buckets:
            for bucket in buckets:
                if _BUCKET.fullmatch(bucket.name) is None or not bucket.is_dir():
                    continue
                with os.scandir(bucket.path) as entries:
                    for entry in entries:
                        if (
                            _KEY.fullmatch(entry.name) is not None
                            and entry.name.startswith(bucket.name)
                            and entry.is_file()
                        ):
                            yield entry.name

    @contextmanager
    def materialize(self, key: str, suffix: str | None = None) -> Iterator[Path]:
        """Lend a temporary hard link or copy and remove its name after the block."""
        if suffix is not None and (
            not isinstance(suffix, str)
            or not suffix.startswith(".")
            or any(character in suffix for character in ("/", "\\", "\0"))
        ):
            raise ValueError("suffix must start with '.' and contain no path separators or NUL")
        target = self._path(key)
        if not target.is_file():
            raise NotFoundError(key)
        temporary_directory = self._root / "tmp"
        _make_directory(temporary_directory)
        path = temporary_directory / f"lend-{time.time_ns()}-{uuid.uuid4().hex}{suffix or ''}"
        try:
            try:
                os.link(target, path)
            except FileNotFoundError as error:
                raise NotFoundError(key) from error
            except OSError:
                try:
                    shutil.copyfile(target, path)
                except FileNotFoundError as error:
                    raise NotFoundError(key) from error
            yield path
        finally:
            _remove_borrowed_name(path)
