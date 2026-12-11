"""The encoded-row path of DuckDBState, and the native row store behind it."""

import subprocess
import sys
import threading
import time

import numpy
import pytest

from csp_gateway import GatewayStruct
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.state import State

rows_module = state_module._rows_native
pytestmark = pytest.mark.skipif(rows_module is None, reason="the native extension is not built")


class _Record(GatewayStruct):
    key: int = 0
    value: str = ""


def _fill(encoded):
    """Encode the missing rows of a query as the REST route does."""
    snapshot, missing, records = encoded
    if missing:
        snapshot.fill(missing, b"[" + b",".join(r.type_adapter().dump_json(r) for r in records) + b"]")
    return snapshot.assemble(prefix=b"[", suffix=b"]")


@pytest.mark.parametrize("off", ["_rows_native", "_USE_ROW_CACHE", "_USE_DUCKDB_STATE"])
def test_no_encoded_query_without_the_extension_the_row_cache_or_duckdb_state(off, monkeypatch):
    monkeypatch.setattr(state_module, off, None if off == "_rows_native" else False)
    state = State[_Record](keyby="key")
    state.insert(_Record(key=1))
    assert state._query_encoded() is None


def test_row_cache_and_native_state_are_on_by_default():
    code = "from csp_gateway.server.gateway.csp import state; print(state._USE_ROW_CACHE, state._USE_NATIVE_STATE)"
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip() == "True True"


def test_rows_are_encoded_once_and_dropped_when_replaced(monkeypatch):
    """A state never queried keeps no rows; served rows are reused, and dropped by the flush that replaces their records."""
    # DuckDBState's flushes; a NativeState's rows are tested in test_state_native_rows
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    state_module.modify_buffer_threshold(2)
    try:
        state = State[_Record](keyby="key")
        impl = state._state_impl
        for key in range(4):
            state.insert(_Record(id=str(key), key=key, value="a"))
        assert impl._rows is None

        first = state._query_encoded()
        assert first.missing == [0, 1, 2, 3]
        body = _fill(first)
        assert impl._rows.stats() == {"rows": 4, "bytes": len(body) - 2 - 3, "ids": 4}
        assert state._query_encoded().missing == []

        # The second insert reaches the buffer threshold, so this thread flushes and invalidates both.
        state.insert(_Record(id="1", key=1, value="b"))
        state.insert(_Record(id="9", key=9, value="b"))
        assert impl._rows.stats()["rows"] == 3
        again = state._query_encoded()
        assert again.missing == [1, 4]
        assert [r.value for r in again.records] == ["b", "b"]
    finally:
        state_module.restore_buffer_threshold()


def test_row_store_api():
    store = rows_module.RowStore()
    store.invalidate(numpy.array([3, 1]))
    snapshot = store.snapshot(numpy.array([1, 2, 3]))
    assert len(snapshot) == 3 and snapshot.missing() == [0, 1, 2]
    with pytest.raises(ValueError, match="not filled"):
        snapshot.assemble()
    snapshot.fill([0, 2], b'[{"a":"x,]"},null]')
    snapshot.fill([1], b"[2]")
    assert snapshot.assemble(prefix=b"[", suffix=b"]") == b'[{"a":"x,]"},2,null]'
    assert snapshot.assemble(1, 10, b",") == b",2,null"
    assert snapshot.assemble(5) == b""
    with pytest.raises(ValueError, match="JSON array of 1 rows, found 2"):
        snapshot.fill([0], b"[1,2]")
    with pytest.raises(IndexError):
        snapshot.fill([3], b"[1]")
    with pytest.raises(BufferError):
        store.snapshot(numpy.array([1.0]))
    with pytest.raises(BufferError):
        store.invalidate(numpy.array([1], dtype=numpy.int32))
    # A strided view is read in order.
    store.snapshot(numpy.arange(10, 16)[::2]).fill([0, 1, 2], b'["zero","two","four"]')
    assert store.snapshot(numpy.array([14, 10, 12])).assemble() == b'"four","zero","two"'
    assert store.stats() == {"rows": 6, "bytes": 33, "ids": 6}
    store.invalidate(numpy.array([10, 1]))
    assert store.stats() == {"rows": 4, "bytes": 16, "ids": 6}
    for ids in (numpy.array([1, 2], dtype=">i8"), numpy.array([[1, 2]], dtype=numpy.int64)):
        for method in (store.snapshot, store.invalidate):
            with pytest.raises(ValueError):
                method(ids)


@pytest.mark.skipif(state_module._store_native is None, reason="the native state store is not built")
def test_store_rejects_out_of_range_constants_and_buffers():
    store_module = state_module._store_native
    store = store_module.Store(_Record, [(("key",), (), store_module.INT, ())], 1)
    store.upsert(_Record(key=1))
    view = store.view()
    assert [r.key for r in view.query([(0, 0, False, 1)])] == [1]
    with pytest.raises(ValueError):
        view.query([(0, 0, False, 2**70)])
    for ids in (numpy.array([0], dtype=">i8"), numpy.array([[0]], dtype=numpy.int64)):
        with pytest.raises(ValueError):
            view.records(ids)


def test_dropping_a_large_row_store_releases_the_gil():
    """Freeing the rows of a large state does not stop other Python threads for as long as it takes."""
    count = 200_000
    store = rows_module.RowStore()
    row = b'"' + b"x" * 400 + b'"'
    store.snapshot(numpy.arange(count, dtype=numpy.int64)).fill(list(range(count)), b"[" + b",".join([row] * count) + b"]")
    gaps, stop = [], threading.Event()

    def tick():
        last = time.perf_counter()
        while not stop.is_set():
            time.sleep(0.0005)
            now = time.perf_counter()
            gaps.append(now - last)
            last = now

    thread = threading.Thread(target=tick)
    thread.start()
    time.sleep(0.1)
    gaps.clear()
    begin = time.perf_counter()
    del store
    dropped = time.perf_counter() - begin
    time.sleep(0.05)
    stop.set()
    thread.join()
    assert max(gaps) < max(dropped / 2, 0.02), (max(gaps), dropped)
