# digestore

digestore is a Python library for a content-addressed store keyed by the sha256 of the stored bytes.

Requires Python 3.12 or later. Files are stored in a local directory you choose; separate
applications can share a directory or use independent stores. The library has no runtime
dependencies.

## Installation

Install from PyPI:

```sh
pip install digestore
```

or with uv:

```sh
uv add digestore
```

The source is at https://github.com/sync-dev-org/digestore.

## Usage

```python
import hashlib
import io
from datetime import timedelta
from pathlib import Path

from digestore import DigestMismatchError, Store

store = Store(Path("./content"))
data = b"hello"
expected = hashlib.sha256(data).hexdigest()
result = store.put(io.BytesIO(data), expected=expected)
print(result.sha256, result.size)

try:
    store.put(io.BytesIO(b"different bytes"), expected=expected)
except DigestMismatchError as error:
    assert error.expected == expected
    assert error.actual == hashlib.sha256(b"different bytes").hexdigest()

with store.open(result.sha256) as content:
    assert content.read() == b"hello"

assert store.exists(result.sha256)
assert store.verify(result.sha256)

with store.materialize(result.sha256, suffix=".txt") as path:
    assert path.name.endswith(".txt")
    assert path.read_bytes() == b"hello"

assert not path.exists()
assert set(store.keys()) == {result.sha256}

# Choose an age longer than any active put or borrowed path needs.
removed = store.prune(older_than=timedelta(days=1))
assert removed == 0

assert store.delete(result.sha256)
assert not store.exists(result.sha256)
assert list(store.keys()) == []
```

`put` accepts a readable binary stream and leaves it open. It returns an immutable
`PutResult` with `sha256` and `size` attributes. Repeated content shares the existing
file at `<store>/<first two hash characters>/<full hash>`. Concurrent processes and
threads can put content into the same store.

Pass `expected` to require a particular sha256. A mismatch removes the temporary
file, leaves stored content untouched, and raises `DigestMismatchError`, a
`ValueError` with `expected` and `actual` hash attributes. Invalid expected hashes
raise `ValueError` before the stream is read.

Keys must contain exactly 64 lowercase hexadecimal characters. An invalid key raises
`ValueError`. `open`, `verify`, and entering `materialize` raise `NotFoundError` (a
`LookupError`) for missing content. `exists` and `delete` return `False` for a missing
key. Verification reports whether the bytes still match their key without modifying
the file.

Stored files have permission `0444` on macOS and Linux. On Windows the library does
not set the read-only attribute. Treat stored and borrowed content as immutable.

`materialize` creates a separate name in `<store>/tmp/` and lends its `Path` for the
`with` block. It uses a hard link to avoid copying data, or a copy when the
filesystem cannot create the link. The name is removed on exit, including when the
block raises an exception, while the stored file is kept. Deleting the stored key
during the block leaves the borrowed path readable until exit. An optional `suffix`
must start with `.` and contain no `/`, `\`, or NUL characters; invalid suffixes
raise `ValueError`. Close files opened through the borrowed path before exiting
the block. On Windows, deletion is retried for up to one second; if it remains
blocked, the name is left in `tmp/` and a `RuntimeWarning` is issued.

`prune(older_than)` removes temporary files and borrowed names older than the given
`datetime.timedelta` and returns how many it removed. It reads creation timestamps
from names, rather than file modification times, and leaves stored content and
unrecognized names untouched. The age has no default: choose a duration longer
than any active writer or reader needs. `keys()` yields the keys matching the
storage layout, excluding `tmp/` and other files; its order is unspecified.

The application decides when stored content may be deleted.
