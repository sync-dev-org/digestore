# digestore

digestore is a Python library for a content-addressed store keyed by the sha256 of the stored bytes.

Requires Python 3.12 or later. Files are stored in a local directory you choose; separate
applications can share a directory or use independent stores. The library has no runtime
dependencies.

## Installation

Install a tagged version with uv, replacing the repository URL placeholder:

```sh
uv add "digestore @ git+<PUBLIC_REPOSITORY_URL>@v0.1.0"
```

## Usage

```python
import io
from pathlib import Path

from digestore import Store

store = Store(Path("./content"))
result = store.put(io.BytesIO(b"hello"))
print(result.sha256, result.size)

with store.open(result.sha256) as content:
    assert content.read() == b"hello"

assert store.exists(result.sha256)
assert store.verify(result.sha256)

with store.materialize(result.sha256) as path:
    assert path.read_bytes() == b"hello"

assert store.delete(result.sha256)
assert not store.exists(result.sha256)
```

`put` accepts a readable binary stream and leaves it open. It returns an immutable
`PutResult` with `sha256` and `size` attributes. Repeated content shares the existing
file at `<store>/<first two hash characters>/<full hash>`. Concurrent processes and
threads can put content into the same store.

Keys must contain exactly 64 lowercase hexadecimal characters. An invalid key raises
`ValueError`. `open`, `verify`, and entering `materialize` raise `NotFoundError` (a
`LookupError`) for missing content. `exists` and `delete` return `False` for a missing
key. Verification reports whether the bytes still match their key without modifying
the file.

Stored files are read-only. `materialize` lends the original file's `Path` without a
copy; use the path within the `with` block. The application decides when content may
be deleted and coordinates deletion with readers.
