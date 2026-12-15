"""`/state` of a NativeState: the same bytes as a DuckDBState serving the same records, never a stale row."""

import gc
import json
import os
import random
import signal
import threading
import time
import weakref
from datetime import datetime, timedelta

import csp
import numpy
import pytest
from csp import ts
from fastapi.testclient import TestClient

from csp_gateway import Filter, FilterCondition, Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes, Query
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.state import State, StateType
from csp_gateway.server.web.routes.shared import _dump_records
from csp_gateway.tests.server.web.test_state_rows import (
    _channels,
    _get,
    _response,
    _Versioned,
    _versioned,
    _Wide,
    _wide,
)

pytestmark = pytest.mark.skipif(state_module._store_native is None, reason="the native state store is not built")


def _states(keyby, monkeypatch, cls=_Wide):
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    duck = State[cls](keyby=keyby)
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    native = State[cls](keyby=keyby)
    assert (duck.state_type(), native.state_type()) == (StateType.DUCKDB, StateType.NATIVE)
    return duck, native


def _filters(*filters) -> Query:
    return Query(filters=[Filter(attr=attr, by=FilterCondition(**by)) for attr, by in filters])


_QUERIES = [
    None,
    _filters(("key", {"value": 50, "where": "<"})),
    _filters(("key", {"value": "120", "where": ">="}), ("flag", {"value": 1.0})),
    _filters(("name", {"value": "name 4, v0", "where": ">"})),
    _filters(("quantity", {"value": 1e16, "where": "<"})),
    _filters(("color", {"value": "2"})),
    _filters(("when", {"when": datetime(2026, 1, 15), "where": ">"})),
    _filters(("leg.price", {"value": 3, "where": ">="})),
    _filters(("key", {"value": "x"})),
]

_ENUM_QUERIES = [
    None,
    _filters(("side", {"value": "buy"})),
    _filters(("level", {"value": 5, "where": ">="})),
    _filters(("level", {"value": "10", "where": "<"}), ("csp_side", {"value": "ASK", "where": "!="})),
    _filters(("named_side", {"value": "SELL"})),
    _filters(("venue", {"value": "LSE", "where": "<="})),
    _filters(("perm", {"value": 3})),
    _filters(("leg.side", {"attr": "side"})),
    _filters(("code", {"attr": "name", "where": ">"})),
    _filters(("sides", {"value": "[]", "where": "!="})),
]


def _warm(state) -> None:
    """A warm-up pass over the rows of ``state``, as the warm-up thread makes it; the rows of a NativeState are then all
    encoded."""
    impl = state._state_impl
    for _ in impl._warm_up():
        pass
    if impl._delegate is None and impl._pending is None:
        assert impl._query_encoded().missing == []


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.parametrize("cache", [True, False, "warmed"], ids=["cache", "no-cache", "warmed"])
@pytest.mark.parametrize("materialize", [True, False])
@pytest.mark.parametrize("batch_size", [1, 7, 500])
@pytest.mark.parametrize("odd", [False, True], ids=["exact", "odd"])
@pytest.mark.parametrize("enums", [False, True], ids=["wide", "enums"])
def test_bodies_match_duckdb_state(enums, odd, batch_size, materialize, cache, monkeypatch):
    """Bodies are byte-identical to a DuckDBState's for native and DuckDB-answered filters, cold and warm, and after a
    warm-up pass, as records are replaced and added, for a wide struct keyed by an int and one keyed by enums and filtered
    on them. With ``odd`` records (of a subclass, or holding values that are not members) those queries or the whole
    state are DuckDB's."""
    from csp_gateway.tests.server.gateway.csp.test_state_native import _Order, _order

    if not cache:
        monkeypatch.setattr(state_module, "_USE_ROW_CACHE", False)
    duck, native = _states(("level", "name"), monkeypatch, _Order) if enums else _states("key", monkeypatch)
    duck_channels, native_channels = _channels({("records", None): duck}), _channels({("records", None): native})
    rng = random.Random(21)

    def same():
        if cache == "warmed":
            _warm(native)
        for query in _ENUM_QUERIES if enums else _QUERIES:
            assert _response(native_channels, query, batch_size, materialize) == _response(duck_channels, query, batch_size, materialize), query

    if enums:
        batches = [[_order(rng, seq, odd) for seq in range(count)] for count in (300, 150)]
    else:
        batches = [[_wide(i, 0) for i in range(300)], [_wide(i, 1) for i in range(0, 300, 3)] + [_wide(i, 0) for i in range(300, 340)]]
        # Keys that are multiples of 13 are records of a subclass
        batches = [[record for record in batch if odd or record.key % 13] for batch in batches]
    for batch, checks in zip(batches, (2, 1)):
        for record in batch:
            duck.insert(record)
            native.insert(record)
        for _ in range(checks):
            same()
    if not enums:
        assert (native._state_impl._delegate is not None) == odd


def test_rows_follow_record_versions(monkeypatch):
    """A query encoding a record while the engine replaces it serves its own snapshot, and the newer record's row is
    served from then on, whichever of the two fills lands first."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Versioned](keyby="key")
    state.insert(_versioned(1, 0))
    channels = _channels({("records", None): state})
    fill_rows = state_module._fill_rows
    inner = []

    def replace_while_encoding(snapshot, positions, records):
        if not inner:
            inner.append(True)
            state.insert(_versioned(1, 1))
            # A second query, after the replacement, encodes and keeps the newer row first
            inner.append(_response(channels))
        fill_rows(snapshot, positions, records)

    monkeypatch.setattr(state_module, "_fill_rows", replace_while_encoding)
    assert [r["version"] for r in json.loads(_response(channels))] == [0]
    assert [r["version"] for r in json.loads(inner[1])] == [1]
    monkeypatch.setattr(state_module, "_fill_rows", fill_rows)
    rows = state._state_impl._rows
    # The older fill landed last and was not kept: the newer row is served without encoding again
    encoded = state._query_encoded()
    assert encoded.missing == [] and [r["version"] for r in json.loads(encoded.snapshot.assemble(prefix=b"[", suffix=b"]"))] == [1]
    assert rows.stats()["rows"] == 1
    # Replaced again: never the old row
    state.insert(_versioned(1, 2))
    assert [r["version"] for r in json.loads(_response(channels))] == [2]


def test_warm_up_racing_a_replacement_leaves_no_stale_row(monkeypatch):
    """The warm-up encoding a record while the engine replaces it keeps nothing a later query serves."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Versioned](keyby="key")
    state.insert(_versioned(1, 0))
    state.insert(_versioned(2, 0))
    channels = _channels({("records", None): state})
    fill_rows = state_module._fill_rows

    def replace_while_encoding(snapshot, positions, records):
        state.insert(_versioned(1, 1))
        fill_rows(snapshot, positions, records)

    monkeypatch.setattr(state_module, "_fill_rows", replace_while_encoding)
    for _ in state._state_impl._warm_up():
        pass
    monkeypatch.setattr(state_module, "_fill_rows", fill_rows)
    assert [r["version"] for r in json.loads(_response(channels))] == [1, 0]


def test_warm_up_racing_a_change_leaves_no_stale_row(monkeypatch):
    """A record changed in place by another thread after the warm-up encoded it, but before the row is kept, is served
    as changed."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Versioned](keyby="key")
    record = _versioned(1, 0)
    state.insert(record)
    channels = _channels({("records", None): state})

    def change_after_encoding(snapshot, positions, records):
        encoded = _dump_records(records)
        thread = threading.Thread(target=setattr, args=(record, "version", 5))
        thread.start()
        thread.join()
        snapshot.fill(positions, encoded)

    monkeypatch.setattr(state_module, "_fill_rows", change_after_encoding)
    for _ in state._state_impl._warm_up():
        pass
    monkeypatch.undo()
    assert [r["version"] for r in json.loads(_response(channels))] == [5]


class _WarmChannels(GatewayChannels):
    records: ts[list[_Versioned]] = None
    ready: ts[_Versioned] = None


class _WarmModule(GatewayModule):
    def connect(self, channels: _WarmChannels) -> None:
        records = [[_versioned(key, 0) for key in range(start, start + 100)] for start in range(0, 700, 100)]
        channels.set_channel(_WarmChannels.records, csp.unroll(csp.const.using(T=list[list[_Versioned]])(records, delay=timedelta(milliseconds=50))))
        channels.set_state(_WarmChannels.records, "key")
        channels.set_channel(_WarmChannels.ready, csp.const(_versioned(0, 0), delay=timedelta(seconds=1)))


@pytest.mark.parametrize("warm_up", [True, False], ids=["warm-up", "no-warm-up"])
def test_warm_up_runs_with_the_gateway(warm_up, free_port, monkeypatch):
    """A running gateway's states are encoded before any query when the warm-up is on, and the bodies are the same;
    the warm-up thread ends when the gateway stops, and starts again with the next."""
    monkeypatch.setattr(state_module, "_WARM_IDLE", 0.05)
    monkeypatch.setattr(state_module, "_USE_WARM_UP", warm_up)
    for _ in range(2):
        gateway = Gateway(
            modules=[_WarmModule(), MountRestRoutes(force_mount_all=True)], channels=_WarmChannels(), settings=GatewaySettings(PORT=free_port)
        )
        gateway.start(rest=True, _in_test=True)
        try:
            client = TestClient(gateway.web_app.get_fastapi())
            for _ in range(100):
                if client.get("/api/v1/last/ready").json():
                    break
                time.sleep(0.1)
            state = gateway.channels.state("records")._state_impl
            assert isinstance(state, state_module.NativeState)
            for _ in range(100):
                if not warm_up or (state._rows is not None and state._rows.stats()["rows"] == 700):
                    break
                time.sleep(0.1)
            assert (state._rows is not None) == warm_up and (state_module._warm_thread is not None) == warm_up
            if warm_up:
                assert state._rows.stats()["rows"] == 700 and state._query_encoded().missing == []
            # The row cache on last, for the next gateway
            assert _get(client, "/api/v1/state/records", False, monkeypatch) == _get(client, "/api/v1/state/records", True, monkeypatch)
        finally:
            gateway.stop()
        assert state_module._warm_thread is None and not state_module._warm_states
        assert not [thread for thread in threading.enumerate() if thread.name == "csp-gateway state warm-up"]


def test_warm_up_keeps_no_replaced_record_alive_between_steps(monkeypatch):
    """Records the engine replaces while a warm-up pass is paused between steps are freed, as without the warm-up."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    # Out of lookup, which would otherwise hold every record
    monkeypatch.setattr(_Versioned, "_include_in_lookup", False)
    state = State[_Versioned](keyby="key")
    records = [_versioned(key, 0) for key in range(50)]
    replaced = [weakref.ref(record) for record in records]
    for record in records:
        state.insert(record)
    del record, records
    _warm(state)
    steps = state._state_impl._warm_up()
    next(steps)
    for key in range(50):
        state.insert(_versioned(key, 1))
    gc.collect()
    assert not [ref for ref in replaced if ref() is not None]
    for _ in steps:
        pass


def test_filling_no_rows_does_nothing():
    snapshot = state_module._rows_native.RowStore().snapshot(numpy.arange(2, dtype=numpy.int64))
    state_module._fill_rows(snapshot, [], [])
    assert snapshot.missing() == [0, 1]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork")
def test_forked_child_warms_its_own_states(monkeypatch):
    """A child forked while the warm-up holds its lock warms its own states, and none of the parent's."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    parent = State[_Versioned](keyby="key")
    state_module._warm_states.add(parent._state_impl)
    with state_module._warm_condition:
        pid = os.fork()
        if pid == 0:
            signal.alarm(20)
            state_module._serving = True
            child = State[_Versioned](keyby="key")
            for key in range(20):
                child.insert(_versioned(key, 0))
            state_module._start_warm_up(child._state_impl)
            for _ in range(200):
                if child._state_impl._rows is not None and child._state_impl._rows.stats()["rows"] == 20:
                    break
                time.sleep(0.05)
            warmed = child._state_impl._rows is not None and state_module._warm_states == {child._state_impl}
            state_module._stop_warm_up(child._state_impl)
            os._exit(0 if warmed else 1)
    state_module._warm_states.discard(parent._state_impl)
    assert os.waitpid(pid, 0)[1] == 0


class _Large(GatewayStruct):
    key: int = 0
    text: str = ""


def test_warm_up_steps_shrink_for_large_rows(monkeypatch):
    """A step encodes fewer rows where the rows are large, so that it holds the GIL for about as long as for small ones."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Large](keyby="key")
    for key in range(64):
        state.insert(_Large(key=key, text="é" * 1_000_000))
    assert sum(1 for _ in state._state_impl._warm_up()) > 16
    assert state._state_impl._query_encoded().missing == []


def test_warm_up_waits_for_states_served_over_rest(free_port, monkeypatch):
    """A gateway not serving its states over REST does not warm them, until a process mounts state routes."""
    monkeypatch.setattr(state_module, "_WARM_IDLE", 0.05)
    monkeypatch.setattr(state_module, "_serving", False)
    gateway = Gateway(modules=[_WarmModule()], channels=_WarmChannels(), settings=GatewaySettings(PORT=free_port))
    gateway.start(rest=False, block=False, _in_test=True)
    try:
        time.sleep(1.5)
        state = gateway.channels.state("records")._state_impl
        assert state._rows is None and state_module._warm_thread is None
        state_module._serve_states()
        for _ in range(100):
            if state._rows is not None and state._rows.stats()["rows"] == 700:
                break
            time.sleep(0.1)
        assert state._rows.stats()["rows"] == 700
    finally:
        gateway.stop()
    assert state_module._warm_thread is None and not state_module._warm_states


def test_warm_up_thread_starts_again_after_dying(monkeypatch, caplog):
    """A warm-up thread ended by an error is logged, and the next state to start warming begins another."""

    class _Broken:
        _warm_up = None
        broke = False

        @property
        def _unwarmed(self):
            if not self.broke:
                self.broke = True
                raise RuntimeError("broken")
            return False

    monkeypatch.setattr(state_module, "_WARM_IDLE", 0.01)
    monkeypatch.setattr(state_module, "_serving", True)
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    broken = _Broken()
    state_module._start_warm_up(broken)
    try:
        state_module._warm_thread.join(5)
        assert not state_module._warm_thread.is_alive() and "State warm-up stopped" in caplog.text
        state = State[_Versioned](keyby="key")
        for key in range(20):
            state.insert(_versioned(key, 0))
        state_module._start_warm_up(state._state_impl)
        try:
            for _ in range(100):
                if state._state_impl._rows is not None and state._state_impl._rows.stats()["rows"] == 20:
                    break
                time.sleep(0.05)
            assert state._state_impl._rows.stats()["rows"] == 20
        finally:
            state_module._stop_warm_up(state._state_impl)
    finally:
        state_module._stop_warm_up(broken)
    assert state_module._warm_thread is None and not state_module._warm_states
