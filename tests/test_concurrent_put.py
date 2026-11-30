"""Independent writers can share one store."""

import hashlib
import io
import multiprocessing
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

import digestore


def _put_repeatedly(root, data, start):
    start.wait(timeout=30)
    store = digestore.Store(root)
    observations = []
    for _ in range(3):
        result = store.put(io.BytesIO(data))
        path = root / result.sha256[:2] / result.sha256
        observations.append((result.sha256, result.size, path.stat().st_ino))
    return observations


def _process_put(root, data, start, results):
    try:
        results.put((True, _put_repeatedly(root, data, start)))
    except BaseException as error:
        results.put((False, repr(error)))


@pytest.mark.req("SP-DIGESTORE-8")
@pytest.mark.req("SP-DIGESTORE-11")
@pytest.mark.req("SP-DIGESTORE-12")
@pytest.mark.parametrize("writers", ["threads", "processes"])
def test_concurrent_puts_preserve_complete_files_and_first_inode(tmp_path, writers):
    """Concurrent writers keep complete content and preserve each first published file."""
    root = tmp_path / "shared"
    payloads = [b"shared bytes" * 32768] * 4 + [b"different bytes", b"other bytes"]
    if writers == "threads":
        start = threading.Barrier(len(payloads))
        with ThreadPoolExecutor(max_workers=len(payloads)) as pool:
            futures = [pool.submit(_put_repeatedly, root, data, start) for data in payloads]
            observations = [future.result(timeout=60) for future in futures]
    else:
        context = multiprocessing.get_context("spawn")
        start = context.Barrier(len(payloads))
        results = context.Queue()
        processes = [
            context.Process(target=_process_put, args=(root, data, start, results))
            for data in payloads
        ]
        try:
            for process in processes:
                process.start()
            messages = [results.get(timeout=60) for _ in processes]
            for process in processes:
                process.join(timeout=30)
                assert process.exitcode == 0
            assert all(success for success, _ in messages), messages
            observations = [rows for _, rows in messages]
        finally:
            for process in processes:
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=10)
            results.close()
            results.join_thread()

    inodes = {}
    expected = {hashlib.sha256(data).hexdigest(): data for data in payloads}
    for rows in observations:
        for key, size, inode in rows:
            assert size == len(expected[key])
            assert inodes.setdefault(key, inode) == inode
    store = digestore.Store(root)
    for key, data in expected.items():
        path = root / key[:2] / key
        assert path.read_bytes() == data
        assert path.stat().st_ino == inodes[key]
        assert store.verify(key) is True
    assert list((root / "tmp").iterdir()) == []
    assert {p for p in root.rglob("*") if p.is_file()} == {root / key[:2] / key for key in expected}
