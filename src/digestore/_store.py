"""Local storage of complete, immutable content files."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol

if os.name != "nt":
    import fcntl

_CHUNK_SIZE = 1024 * 1024
_READ_BITS = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
_KEY = re.compile(r"[0-9a-f]{64}")


class _BinaryReader(Protocol):
    def read(self, size: int, /) -> bytes: ...


@dataclass(frozen=True)
class PutResult:
    """The sha256 key and byte count of a stored stream."""

    sha256: str
    size: int


class NotFoundError(LookupError):
    """The requested key has no file in the store."""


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
        if not isinstance(key, str) or _KEY.fullmatch(key) is None:
            raise ValueError("key must contain exactly 64 lowercase hexadecimal characters")
        return self._root / key[:2] / key

    def put(self, stream: _BinaryReader) -> PutResult:
        """Store a binary stream without closing it and return its hash and size."""
        temporary_directory = self._root / "tmp"
        _make_directory(temporary_directory)
        fd, name = tempfile.mkstemp(dir=temporary_directory)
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
                os.chmod(temporary, _READ_BITS)
                os.fsync(destination.fileno())
            key = digest.hexdigest()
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

    @contextmanager
    def materialize(self, key: str) -> Iterator[Path]:
        """Lend the original local path for the duration of the caller's block."""
        path = self._path(key)
        if not path.is_file():
            raise NotFoundError(key)
        yield path
