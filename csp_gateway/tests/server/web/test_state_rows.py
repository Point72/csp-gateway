"""`/state` answered from the native row store: the same bytes as encoding the records, under concurrent inserts."""

import asyncio
import hashlib
import json
import random
import threading
import time
from datetime import UTC, datetime, timedelta, timezone
from enum import Enum
from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import csp
import pytest
from csp import ts
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field
from pydantic_core import PydanticSerializationError

from csp_gateway import Filter, FilterCondition, Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes, Query
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.channels import Channels
from csp_gateway.server.gateway.csp.state import State
from csp_gateway.server.web.routes import state as state_routes
from csp_gateway.server.web.routes.state import add_state_routes
from csp_gateway.utils import NoProviderException
from csp_gateway.utils.struct.base import type_adapter_for

_ROWS = state_module._rows_native
pytestmark = pytest.mark.skipif(_ROWS is None, reason="the native extension is not built")


class _Color(Enum):
    RED = 1
    BLUE = 2


class _Leg(GatewayStruct):
    venue: str = ""
    price: float = 0.0


class _Wide(GatewayStruct):
    key: int = 0
    name: str
    quantity: float = 0.0
    flag: bool = False
    when: datetime | None = None
    span: timedelta | None = None
    color: _Color = _Color.RED
    leg: _Leg | None = None
    legs: list[_Leg] = []
    tags: dict[str, int] = {}
    note: str = Field(default="", serialization_alias="comment")
    extra: Any = None


class _WideChild(_Wide):
    level: int = 1


class _Plain(BaseModel):
    key: int = 0
    text: str = ""


_START = datetime(2026, 1, 1)


def _wide(i: int, version: int = 0) -> _Wide:
    kwargs = {
        "id": f"{i}",
        "timestamp": _START + timedelta(microseconds=i),
        "key": i,
        "quantity": [float(i), float("nan"), float("inf"), -0.0, 1e16, 5e-324][i % 6],
        "flag": bool(i % 2),
        "color": _Color.BLUE if i % 4 else _Color.RED,
        "note": f'n"{i}\\é{version}',
    }
    # Unset fields vary between records, so the batched dump splits them into runs.
    if i % 3:
        kwargs["name"] = f"name {i}, v{version}"
    if i % 5 == 0:
        kwargs["leg"] = _Leg(venue="X,]}", price=i / 7)
        kwargs["legs"] = [_Leg(venue=str(j)) for j in range(i % 3)]
    if i % 7 == 0:
        kwargs["when"] = datetime(2026, 2, 1, tzinfo=timezone(timedelta(hours=-5))) if i % 2 else datetime(2026, 2, 1)
        kwargs["span"] = timedelta(seconds=i, microseconds=3)
        kwargs["tags"] = {"a": i, "b,": -i}
    if i % 11 == 0:
        kwargs["extra"] = {"at": datetime(2026, 3, 1, tzinfo=UTC), "values": [1, None, "x"]}
    return (_WideChild if i % 13 == 0 else _Wide)(**kwargs)


def _channels(states: dict) -> Channels:
    class _Channels(Channels):
        """Channels whose states are given rather than requested from a running engine."""

        def state(self, field, indexer=None, *, timeout=None):
            if (field, indexer) not in states:
                raise NoProviderException(field)
            return states[field, indexer]

    return _Channels()


def _client(states: dict, model, *, basket: bool = False, batch_size: int = 500, materialize: bool = True) -> TestClient:
    app = FastAPI()
    app.gateway = SimpleNamespace(channels=_channels(states))
    router = APIRouter()
    add_state_routes(router, field="records", model=model, subroute_key=str if basket else None, batch_size=batch_size, materialize=materialize)
    app.include_router(router, prefix="/state")
    return TestClient(app)


def _get(client: TestClient, path: str, native: bool, monkeypatch, **kwargs):
    monkeypatch.setattr(state_module, "_rows_native", _ROWS if native else None)
    response = client.get(path, **kwargs)
    return response.status_code, "content-length" in response.headers, hashlib.sha256(response.content).hexdigest(), response.content


def _query(where: str, value) -> dict:
    return {"query": Query(filters=[Filter(attr="key", by=FilterCondition(value=value, where=where))]).model_dump_json()}


@pytest.mark.parametrize("materialize", [True, False])
@pytest.mark.parametrize("batch_size", [1, 2, 500, 4999, 5000, 5001])
def test_state_bytes_match_encoding_records(batch_size, materialize, monkeypatch):
    """Cold, partly cached and warm native bodies are the bodies of encoding the records, as rows are replaced and added."""
    count = 10_003 if batch_size > 2 else 1_500
    state = State[_Wide](keyby="key")
    for i in range(count):
        state.insert(_wide(i))
    client = _client({("records", None): state}, _Wide, batch_size=batch_size, materialize=materialize)

    def same(**params):
        native = _get(client, "/state/records", True, monkeypatch, params=params)
        assert native == _get(client, "/state/records", False, monkeypatch, params=params)
        return native

    # A filtered query caches a subset first, so the unfiltered one mixes cached and fresh rows.
    same(**_query("<", count // 3))
    same(**_query(">", count))
    status, _, _, body = same()
    assert status == 200 and len(json.loads(body)) == count
    same()
    # Replace some records, add new ones, then query again.
    for i in range(0, count + 50, 17):
        state.insert(_wide(i, version=1))
    same()
    same(**_query(">=", count - 600))


@pytest.mark.parametrize("materialize", [True, False])
def test_dict_basket_key_routes_and_missing_states(materialize, monkeypatch):
    states = {("records", "A"): State[_Wide](keyby="key"), ("records", "B"): State[_Wide](keyby="key"), ("records", None): State[_Wide](keyby="key")}
    for i in range(30):
        states["records", "AB"[i % 2]].insert(_wide(i))
    client = _client(states, _Wide, basket=True, batch_size=4, materialize=materialize)
    for path in ("/state/records/A", "/state/records/B", "/state/records/A", "/state/records", "/state/records/C", "/state/other"):
        native = _get(client, path, True, monkeypatch)
        assert native == _get(client, path, False, monkeypatch)
    assert _get(client, "/state/records/C", True, monkeypatch)[0] == 404
    assert _get(client, "/state/records", True, monkeypatch)[3] == b"[]"


@pytest.mark.parametrize("materialize", [True, False])
def test_plain_model_state(materialize, monkeypatch):
    state = State[_Plain](keyby="key")
    for i in range(20):
        state.insert(_Plain(key=i % 12, text=f"t{i}"))
    client = _client({("records", None): state}, _Plain, batch_size=5, materialize=materialize)
    for _ in range(2):
        assert _get(client, "/state/records", True, monkeypatch) == _get(client, "/state/records", False, monkeypatch)


def test_failed_query_answers_empty(monkeypatch):
    """The state's safety net still turns a failing query into an empty answer."""
    # DuckDBState's own machinery; a NativeState's is tested in test_state_native_rows
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    state = State[_Wide](keyby="key")
    state.insert(_wide(1))
    impl = state._state_impl
    connection = Mock(wraps=impl._con)
    connection.sql.side_effect = RuntimeError("query failed")
    monkeypatch.setattr(impl, "_con", connection)
    client = _client({("records", None): state}, _Wide)
    assert _get(client, "/state/records", True, monkeypatch) == _get(client, "/state/records", False, monkeypatch)
    assert _get(client, "/state/records", True, monkeypatch)[3] == b"[]"


@pytest.mark.parametrize("materialize", [True, False])
def test_unserializable_record_still_raises(materialize, monkeypatch):
    state = State[_Wide](keyby="key")
    state.insert(_wide(1))
    state.insert(_Wide(key=2, extra=object()))
    client = _client({("records", None): state}, _Wide, batch_size=1, materialize=materialize)
    for native in (True, False):
        with pytest.raises(PydanticSerializationError):
            _get(client, "/state/records", native, monkeypatch)


class _GatewayChannels(GatewayChannels):
    wide: ts[_Wide] = None
    wide_lists: ts[list[_Wide]] = None
    ready: ts[_Leg] = None


class _GatewayModule(GatewayModule):
    def connect(self, channels: _GatewayChannels) -> None:
        records = [_wide(i) for i in range(700)]
        channels.set_channel(_GatewayChannels.wide, csp.unroll(csp.const.using(T=list[_Wide])(records, delay=timedelta(milliseconds=50))))
        channels.set_state(_GatewayChannels.wide, "key")
        lists = [records[i : i + 9] for i in range(0, len(records), 9)]
        channels.set_channel(_GatewayChannels.wide_lists, csp.unroll(csp.const.using(T=list[list[_Wide]])(lists, delay=timedelta(milliseconds=50))))
        channels.set_state(_GatewayChannels.wide_lists, ("key", "flag"))
        channels.set_channel(_GatewayChannels.ready, csp.const(_Leg(venue="ready"), delay=timedelta(seconds=1)))


def test_running_gateway_states(free_port, monkeypatch):
    """A running gateway's struct and list-channel states answer with the same bytes either way."""
    gateway = Gateway(
        modules=[_GatewayModule(), MountRestRoutes(force_mount_all=True)],
        channels=_GatewayChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        for _ in range(100):
            if client.get("/api/v1/last/ready").json():
                break
            time.sleep(0.1)
        query = _query("<", 300)
        for path, params in [
            ("/api/v1/state/wide", {}),
            ("/api/v1/state/wide-lists", query),
            ("/api/v1/state/wide_lists", {}),
            ("/api/v1/state/wide", query),
        ]:
            native = _get(client, path, True, monkeypatch, params=params)
            assert native[0] == 200 and len(json.loads(native[3])) > 100
            assert native == _get(client, path, False, monkeypatch, params=params) == _get(client, path, True, monkeypatch, params=params)
    finally:
        gateway.stop()


# Concurrency


class _Versioned(GatewayStruct):
    key: int = 0
    version: int = 0
    payload: str = ""


def _versioned(key: int, version: int) -> _Versioned:
    return _Versioned(id=f"{key}:{version}", timestamp=_START, key=key, version=version, payload=f"{key}-{version}" * 8)


def _response(channels, query=None, batch_size=500, materialize=True):
    response = state_routes._state_response(channels, "records", None, query, batch_size, materialize)
    if materialize:
        return response.body

    async def read():
        return b"".join([chunk async for chunk in response.body_iterator])

    return asyncio.run(read())


def test_fill_racing_a_replacement_is_not_served_later(monkeypatch):
    """A query encoding a record while the engine replaces it answers from its own snapshot, and leaves nothing stale."""
    # DuckDBState's own machinery; a NativeState's is tested in test_state_native_rows
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    state = State[_Versioned](keyby="key")
    state.insert(_versioned(1, 0))
    channels = _channels({("records", None): state})
    fill_rows = state_module._fill_rows
    raced = []

    def replace_while_encoding(snapshot, positions, records):
        if not raced:
            raced.append(True)
            # The engine thread ticks a newer record for the same key and flushes it, as the query encodes the old one.
            state.insert(_versioned(1, 1))
            state._state_impl.load_data()
        fill_rows(snapshot, positions, records)

    monkeypatch.setattr(state_module, "_fill_rows", replace_while_encoding)
    assert [r["version"] for r in json.loads(_response(channels))] == [0]
    assert raced
    assert [r["version"] for r in json.loads(_response(channels))] == [1]


@pytest.mark.parametrize("native", [True, False])
def test_streamed_response_keeps_its_snapshot(native, monkeypatch):
    """Records replaced while a response streams do not change it, and the replacement is not held up by it."""
    monkeypatch.setattr(state_module, "_rows_native", _ROWS if native else None)
    state = State[_Versioned](keyby="key")
    for key in range(6):
        state.insert(_versioned(key, 0))
    channels = _channels({("records", None): state})
    _response(channels)
    response = state_routes._state_response(channels, "records", None, None, 2, False)

    def replace_all():
        for key in range(6):
            state.insert(_versioned(key, 1))
        state._state_impl.load_data()

    async def read():
        chunks = [await anext(response.body_iterator), await anext(response.body_iterator)]
        writer = threading.Thread(target=replace_all)
        writer.start()
        writer.join(timeout=10)
        assert not writer.is_alive(), "the replacement waited on the streaming response"
        chunks += [chunk async for chunk in response.body_iterator]
        return b"".join(chunks)

    assert [r["version"] for r in json.loads(asyncio.run(read()))] == [0] * 6
    assert [r["version"] for r in json.loads(_response(channels))] == [1] * 6


def _check_snapshot(rows: list[dict], keys: int, filtered: bool) -> None:
    """Rows must be the state after some prefix of the writer's inserts (see test_concurrent_queries_serve_snapshots)."""
    served = {row["key"]: row["version"] for row in rows}
    assert len(served) == len(rows)
    for row in rows:
        assert row == json.loads(type_adapter_for(_Versioned).dump_json(_versioned(row["key"], row["version"])))
    old = [served[key] for key in sorted(served) if key < keys]
    # Each round replaces the old keys in key order, so versions fall by at most one, once, along the keys.
    assert old == sorted(old, reverse=True) and (not old or old[0] - old[-1] <= 1), old
    if filtered or not old:
        return
    current = old[0]
    replaced = sum(version == current for version in old) + (current > 0 and keys + current - 1 in served)
    expected = {key: current if key < replaced else current - 1 for key in range(keys)}
    expected.update({keys + r - 1: r for r in range(1, current + 1) if r < current or replaced > keys})
    assert served == expected


@pytest.mark.parametrize("native", [True, False], ids=["native", "duckdb"])
def test_concurrent_queries_serve_snapshots(native, monkeypatch):
    """Readers polling while a writer replaces and adds records across the buffer threshold only ever see consistent snapshots.

    Round ``r`` replaces keys ``0..keys-1`` with version ``r``, in order, then adds key ``keys + r - 1``.
    A query flushes the buffer before it selects, so it must see the state after some prefix of those inserts:
    a stale cached row breaks that pattern.
    """
    keys, rounds = 40, 150
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", native)
    state_module.modify_buffer_threshold(7)
    try:
        state = State[_Versioned](keyby="key")
        for key in range(keys):
            state.insert(_versioned(key, 0))
        channels = _channels({("records", None): state})
        done = threading.Event()
        errors = []
        served = []

        def write():
            try:
                for r in range(1, rounds + 1):
                    for key in range(keys):
                        state.insert(_versioned(key, r))
                    state.insert(_versioned(keys + r - 1, r))
            finally:
                done.set()

        def read(seed):
            rng = random.Random(seed)
            try:
                while not done.is_set() or len(served) < 20:
                    filtered = rng.random() < 0.3
                    query = Query(filters=[Filter(attr="key", by=FilterCondition(value=keys // 2, where="<"))]) if filtered else None
                    body = _response(channels, query, rng.choice([1, 3, 500]), rng.random() < 0.5)
                    _check_snapshot(json.loads(body), keys, filtered)
                    served.append(len(body))
            except Exception as error:  # noqa: BLE001
                errors.append(error)

        readers = [threading.Thread(target=read, args=(seed,)) for seed in range(4)]
        for reader in readers:
            reader.start()
        write()
        for reader in readers:
            reader.join(timeout=60)
        assert not errors, errors[0]
        assert len(served) >= 20
        # The final state, through the same store.
        _check_snapshot(json.loads(_response(channels)), keys, False)
        assert len(json.loads(_response(channels))) == keys + rounds
    finally:
        state_module.restore_buffer_threshold()


@pytest.mark.parametrize("payload", [None, "\ud800"], ids=["unvalidated timestamp", "lone surrogate"])
def test_failed_flush_answers_as_without_the_row_cache(payload, monkeypatch):
    """After a flush that fails part-way (one record of the batch cannot be encoded), the route answers every query
    with the status and body it gives with the row cache off: no row of a record the flush replaced is served."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    by_key = _query("==", 1)

    def answers(cache):
        monkeypatch.setattr(state_module, "_USE_ROW_CACHE", cache)
        state = State[_Versioned](keyby="key")
        state.insert(_versioned(1, 0))
        state.insert(_versioned(2, 0))
        # A body that cannot be encoded is a 500, as it is without the cache
        client = TestClient(_client({("records", None): state}, _Versioned).app, raise_server_exceptions=False)
        warm = _get(client, "/state/records", True, monkeypatch)[::3]
        bad = _versioned(2, 1)
        # Assigned without validation, so encoding it raises
        if payload is None:
            bad.timestamp = "2020-01-01"
        else:
            bad.payload = payload
        state.insert(_versioned(1, 1))
        state.insert(bad)
        after = [_get(client, "/state/records", True, monkeypatch, **params)[::3] for params in ({"params": by_key}, {"params": by_key}, {})]
        return warm, after

    with_cache, without = answers(True), answers(False)
    assert with_cache == without
    assert json.loads(without[1][1][1])[0]["version"] == 1
