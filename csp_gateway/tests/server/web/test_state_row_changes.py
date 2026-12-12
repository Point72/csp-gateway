"""`/state` with the row cache on, for records changed in place after they were served, without ticking again.

Every form of change the cache notices must give the body the route gives with the row cache off, over both
backends; the forms it cannot notice are pinned as expected failures.
"""

import gc
import json
import random
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import csp
import pytest
from csp import ts
from fastapi import APIRouter, FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict

from csp_gateway import Filter, FilterCondition, Gateway, GatewayChannels, GatewayModule, GatewaySettings, GatewayStruct, MountRestRoutes, Query
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.state import State
from csp_gateway.server.web.routes import state as state_routes
from csp_gateway.server.web.routes.shared import _dump_records
from csp_gateway.server.web.routes.state import add_state_routes
from csp_gateway.tests.server.web.test_state_rows import _channels
from csp_gateway.utils.struct import _watch

pytestmark = pytest.mark.skipif(state_module._rows_native is None, reason="the native extension is not built")


@pytest.fixture(autouse=True, params=["duckdb", "native"])
def _row_cache(request, monkeypatch):
    """The row cache on, over each backend."""
    if request.param == "native" and state_module._store_native is None:
        pytest.skip("the native store is not built")
    monkeypatch.setattr(state_module, "_USE_ROW_CACHE", True)
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", request.param == "native")


class _Leg(GatewayStruct):
    venue: str = ""
    price: float = 0.0


class _Plain(BaseModel):
    note: str = ""


class _CustomPlain(BaseModel):
    """A plain model whose class changes assignment itself: left alone."""

    note: str = ""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)


class _Order(GatewayStruct):
    key: int = 0
    exchange_id: str | None = None
    quantity: float = 0.0
    leg: _Leg | None = None
    legs: list[_Leg] = []
    legs_by_venue: dict[str, _Leg] = {}
    tags: list[str] = []
    counts: dict[str, int] = {}
    plain: _Plain | None = None
    plains: list[_Plain] = []
    custom: _CustomPlain | None = None
    extra: Any = None


class _CheckedOrder(_Order):
    model_config = ConfigDict(validate_assignment=True)


class _AuditedOrder(_Order):
    """A struct with its own ``__setattr__``, which defers to GatewayStruct's."""

    def __setattr__(self, name, value):
        super().__setattr__(name, value)


def _order(key: int, cls: type = _Order) -> _Order:
    return cls(
        id=str(key),
        timestamp=datetime(2026, 1, 1),
        key=key,
        quantity=float(key),
        leg=_Leg(venue="X", price=1.0),
        legs=[_Leg(venue="A"), _Leg(venue="B")],
        legs_by_venue={"A": _Leg(venue="A")},
        tags=["t"],
        counts={"n": 1},
        plain=_Plain(note="p"),
        plains=[_Plain(note="a"), _Plain(note="b")],
        custom=_CustomPlain(note="c"),
        extra={"leg": _Leg(venue="E")},
    )


def _client(states: dict, batch_size: int = 500, materialize: bool = True) -> TestClient:
    app = FastAPI()
    app.gateway = SimpleNamespace(channels=_channels(states))
    router = APIRouter()
    for field, _ in states:
        add_state_routes(router, field=field, model=_Order, batch_size=batch_size, materialize=materialize)
    app.include_router(router, prefix="/state")
    return TestClient(app, raise_server_exceptions=False)


def _answer(client: TestClient, monkeypatch, cache: bool, path: str = "/state/records") -> tuple[int, bytes]:
    monkeypatch.setattr(state_module, "_USE_ROW_CACHE", cache)
    try:
        response = client.get(path)
    finally:
        monkeypatch.setattr(state_module, "_USE_ROW_CACHE", True)
    return response.status_code, response.content


def _served_then_changed(monkeypatch, change, cls: type = _Order, batch_size: int = 500, materialize: bool = True):
    """Serve three records with the cache on, apply ``change`` to the second one, and answer again both ways."""
    state = State[cls](keyby="key")
    records = [_order(key, cls) for key in range(3)]
    for record in records:
        state.insert(record)
    client = _client({("records", None): state}, batch_size, materialize)
    before = _answer(client, monkeypatch, True)
    assert before == _answer(client, monkeypatch, False)
    change(records[1])
    cached, fresh = _answer(client, monkeypatch, True), _answer(client, monkeypatch, False)
    # The change is in the body (or, for an unserializable change, the status), as without the cache
    assert fresh != before
    return cached, fresh


def _set_leg(record):
    record.leg = _Leg(venue="Y")


def _set_then_change_new_leg(record):
    record.leg = _Leg(venue="Y")
    record.leg.price = 9.0


def _extend_tags(record):
    # Augmented assignment assigns the field again
    record.tags += ["u"]


def _delete_quantity(record):
    del record.quantity


def _set_field_and_nested_field(record):
    record.exchange_id = "EX-1"
    record.leg.price = 7.0


COVERED = {
    "field": lambda r: setattr(r, "exchange_id", "EX-1"),
    "number added to": lambda r: setattr(r, "quantity", r.quantity + 5),
    "nested struct field": lambda r: setattr(r.leg, "price", 2.5),
    "nested struct replaced": _set_leg,
    "replaced nested struct then changed": _set_then_change_new_leg,
    "struct in a list": lambda r: setattr(r.legs[1], "price", 3.5),
    "struct in a dict": lambda r: setattr(r.legs_by_venue["A"], "price", 4.5),
    "struct in an Any field": lambda r: setattr(r.extra["leg"], "price", 5.5),
    "list replaced": lambda r: setattr(r, "tags", ["t", "u"]),
    "list extended with +=": _extend_tags,
    "dict replaced": lambda r: setattr(r, "counts", {"n": 2}),
    "plain model replaced": lambda r: setattr(r, "plain", _Plain(note="q")),
    "plain model field": lambda r: setattr(r.plain, "note", "q"),
    "plain model in a list": lambda r: setattr(r.plains[1], "note", "q"),
    "field deleted": _delete_quantity,
    "field and nested field": _set_field_and_nested_field,
}


@pytest.mark.parametrize("materialize", [True, False])
@pytest.mark.parametrize("change", list(COVERED.values()), ids=list(COVERED))
def test_changes_made_in_place_are_served(change, materialize, monkeypatch):
    """A served record changed in place gives the body (and status) the route gives with the row cache off; streamed, the
    rows are encoded a batch at a time, the changed record's in a later batch."""
    cached, fresh = _served_then_changed(monkeypatch, change, batch_size=500 if materialize else 1, materialize=materialize)
    assert cached == fresh


@pytest.mark.parametrize("cls", [_CheckedOrder, _AuditedOrder], ids=["validate_assignment", "own __setattr__"])
def test_changes_are_served_for_structs_with_their_own_assignment(cls, monkeypatch):
    cached, fresh = _served_then_changed(monkeypatch, lambda r: setattr(r, "exchange_id", "EX-1"), cls)
    assert cached == fresh


def test_record_in_two_states_is_fresh_in_both(monkeypatch):
    one, two = State[_Order](keyby="key"), State[_Order](keyby="key")
    record = _order(1)
    one.insert(_order(0))
    one.insert(record)
    two.insert(record)
    client = _client({("one", None): one, ("two", None): two})
    for path in ("/state/one", "/state/two"):
        assert _answer(client, monkeypatch, True, path)[0] == 200
    record.leg.price = 8.0
    for path in ("/state/one", "/state/two"):
        assert _answer(client, monkeypatch, True, path) == _answer(client, monkeypatch, False, path)
        assert b'"price":8.0' in _answer(client, monkeypatch, True, path)[1]


def test_replaced_record_changed_later_leaves_the_current_one_served(monkeypatch):
    """A record replaced by a newer one for its key, then changed, does not disturb what is served."""
    state = State[_Order](keyby="key")
    old = _order(1)
    state.insert(old)
    client = _client({("records", None): state})
    _answer(client, monkeypatch, True)
    state.insert(_order(1))
    assert _answer(client, monkeypatch, True) == _answer(client, monkeypatch, False)
    old.exchange_id = "EX-old"
    assert _answer(client, monkeypatch, True) == _answer(client, monkeypatch, False)
    assert b"EX-old" not in _answer(client, monkeypatch, True)[1]


def test_change_racing_a_fill_is_not_served_later(monkeypatch):
    """A record changed by another thread after the query encoded it, but before the row is kept, is not served stale later."""
    state = State[_Order](keyby="key")
    record = _order(1)
    state.insert(record)
    client = _client({("records", None): state})
    raced = []

    def change_after_encoding(snapshot, positions, records):
        encoded = _dump_records(records)
        if not raced:
            raced.append(True)
            # The engine thread stamps the order while the query still holds the old bytes
            thread = threading.Thread(target=setattr, args=(record, "exchange_id", "EX-1"))
            thread.start()
            thread.join()
        snapshot.fill(positions, encoded)

    monkeypatch.setattr(state_module, "_fill_rows", change_after_encoding)
    status, body = _answer(client, monkeypatch, True)
    assert raced and status == 200 and json.loads(body)[0]["exchange_id"] is None
    assert json.loads(_answer(client, monkeypatch, True)[1])[0]["exchange_id"] == "EX-1"


def test_concurrent_changes_are_never_served_stale(monkeypatch):
    """Readers polling while a writer keeps changing served records in place: every row served is at least as new as
    the record was when its query started, and once the writer stops the body is the one without the cache."""
    keys = 60
    state = State[_Order](keyby="key")
    records = [_order(key) for key in range(keys)]
    for record in records:
        # Values only grow from here
        record.quantity = record.leg.price = 0.0
        state.insert(record)
    channels = _channels({("records", None): state})
    done = threading.Event()
    errors = []
    answers = []

    def write():
        rng = random.Random(0)
        try:
            for n in range(1, 4001):
                record = records[rng.randrange(keys)]
                if n % 2:
                    record.quantity = float(n)
                else:
                    record.leg.price = float(n)
                if n % 100 == 0:
                    time.sleep(0.001)
        finally:
            done.set()

    def read(seed):
        rng = random.Random(seed)
        try:
            while not done.is_set() or len(answers) < 20:
                floor = {r.key: (r.quantity, r.leg.price) for r in records}
                body = state_routes._state_response(channels, "records", None, None, rng.choice([1, 7, 500]), True).body
                for row in json.loads(body):
                    low_quantity, low_price = floor[row["key"]]
                    assert row["quantity"] >= low_quantity and row["leg"]["price"] >= low_price, (row, floor[row["key"]])
                answers.append(len(body))
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    readers = [threading.Thread(target=read, args=(seed,)) for seed in range(4)]
    for reader in readers:
        reader.start()
    write()
    for reader in readers:
        reader.join(timeout=60)
    assert not errors, errors[0]
    client = _client({("records", None): state})
    assert _answer(client, monkeypatch, True) == _answer(client, monkeypatch, False)


def test_native_state_filters_a_served_record_by_its_new_values(request, monkeypatch):
    """NativeState's filter columns follow a served record changed in place (DuckDBState's keep its values as of its
    last tick, with or without the cache)."""
    if "native" not in request.node.callspec.id:
        pytest.skip("NativeState only")
    state = State[_Order](keyby="key")
    records = [_order(key) for key in range(3)]
    for record in records:
        state.insert(record)
    client = _client({("records", None): state})
    by_quantity = {"query": Query(filters=[Filter(attr="quantity", by=FilterCondition(value=50.0, where=">"))]).model_dump_json()}
    # Served, then filtered on, so the column holds the old values
    assert len(client.get("/state/records").json()) == 3
    assert client.get("/state/records", params=by_quantity).json() == []
    records[1].quantity = 99.0
    assert [row["key"] for row in client.get("/state/records", params=by_quantity).json()] == [1]


def test_pydantic_itself_is_left_alone(monkeypatch):
    """Serving a record that holds models of every kind changes the assignment of plain model classes only."""
    setattr_ = BaseModel.__setattr__
    state = State[_Order](keyby="key")
    record = _order(1)
    record.extra = [_Plain(), {"q": Query()}]
    state.insert(record)
    _answer(_client({("records", None): state}), monkeypatch, True)
    assert BaseModel.__setattr__ is setattr_
    assert _CustomPlain.__setattr__ is not _Plain.__setattr__ and Query.__setattr__ is not setattr_


def test_records_replaced_while_served_leave_no_watches_behind(monkeypatch):
    """Watching costs memory for the records a state holds, not for every record it ever served."""
    state = State[_Order](keyby="key")
    client = _client({("records", None): state})
    held = len(_watch._watches)
    for _ in range(50):
        for key in range(20):
            state.insert(_order(key))
        assert _answer(client, monkeypatch, True)[0] == 200
    # Each record and the nine models in it
    assert len(_watch._watches) <= held + 20 * 10


def _watched(*structs) -> bool:
    return any(id(struct) in _watch._watches for struct in structs)


def test_record_replaced_while_its_query_watches_it_leaves_no_watch_behind(monkeypatch):
    """The engine replacing a record between a query's snapshot and its watch does not leave the old record watched."""
    state = State[_Order](keyby="key")
    old = _order(1)
    state.insert(old)
    watch = state_module.watch

    def replace_first(records, number, tokens):
        state.insert(_order(1))
        if isinstance(state._state_impl, state_module.DuckDBState):
            state._state_impl.load_data()
        watch(records, number, tokens)

    monkeypatch.setattr(state_module, "watch", replace_first)
    assert _answer(_client({("records", None): state}), monkeypatch, True)[0] == 200
    assert not _watched(old, *_watch._reached(old, _watch._nested_fields(_Order)))


def test_hand_over_leaves_no_watches_behind(request, monkeypatch):
    if "native" not in request.node.callspec.id:
        pytest.skip("NativeState only")
    state = State[_Order](keyby="key")
    records = [_order(key) for key in range(3)]
    for record in records:
        state.insert(record)
    client = _client({("records", None): state})
    _answer(client, monkeypatch, True)
    # A record of a subclass hands the state to a DuckDBState, which watches the records it serves for itself
    state.insert(_order(9, _CheckedOrder))
    _answer(client, monkeypatch, True)
    assert state._state_impl._delegate is not None
    for record in records:
        state.insert(_order(record.key))
    _answer(client, monkeypatch, True)
    assert not _watched(*records)


def test_plain_model_reached_before_its_base_class(monkeypatch):
    """A plain model class whose base class is hooked after it still assigns once, and is noticed."""

    class _Base(BaseModel):
        note: str = ""

    class _Sub(_Base):
        pass

    state = State[_Order](keyby="key")
    record = _order(1)
    # The last item is reached first
    record.extra = [_Base(), _Sub()]
    state.insert(record)
    client = _client({("records", None): state})
    _answer(client, monkeypatch, True)
    record.extra[1].note = "q"
    assert _answer(client, monkeypatch, True) == _answer(client, monkeypatch, False)
    assert b'"note":"q"' in _answer(client, monkeypatch, True)[1]


def test_state_let_go_of_leaves_no_watches_behind(monkeypatch):
    state = State[_Order](keyby="key")
    for key in range(20):
        state.insert(_order(key))
    client = _client({("records", None): state})
    _answer(client, monkeypatch, True)
    with_state = len(_watch._watches)
    del state, client
    gc.collect()
    # The watches go at the next watch, by any state
    other = State[_Order](keyby="key")
    other.insert(_order(0))
    _answer(_client({("records", None): other}), monkeypatch, True)
    assert len(_watch._watches) <= with_state - 20 * 10 + 10


def test_state_collected_while_watches_change_does_not_deadlock(monkeypatch):
    """A served state freed by the garbage collector while another thread holds the watch lock (a collection can run
    at any allocation) neither waits for the lock nor breaks the watches."""
    state = State[_Order](keyby="key")
    state.insert(_order(0))
    _answer(_client({("records", None): state}), monkeypatch, True)
    # Only the collector frees it
    state.cycle = state
    del state
    done = threading.Event()

    def collect():
        with _watch._lock:
            gc.collect()
        done.set()

    thread = threading.Thread(target=collect, daemon=True)
    thread.start()
    assert done.wait(30), "the collector waited for the watch lock"


# Changes the cache cannot notice: the row keeps the JSON it was first served with until the record ticks again


def _set_in_dict(record):
    record.__dict__["exchange_id"] = "EX-1"


UNCOVERED = {
    "list appended to": lambda r: r.tags.append("u"),
    "dict item set": lambda r: r.counts.__setitem__("n", 2),
    "model with its own __setattr__": lambda r: setattr(r.custom, "note", "q"),
    "object.__setattr__": lambda r: object.__setattr__(r, "exchange_id", "EX-1"),
    "__dict__ write": _set_in_dict,
}


@pytest.mark.xfail(strict=True, reason="changes inside containers, around __setattr__, and to models with their own __setattr__ are not noticed")
@pytest.mark.parametrize("change", list(UNCOVERED.values()), ids=list(UNCOVERED))
def test_changes_the_cache_cannot_notice(change, monkeypatch):
    cached, fresh = _served_then_changed(monkeypatch, change)
    assert cached == fresh


def test_uncovered_change_is_served_once_the_record_ticks_again(monkeypatch):
    state = State[_Order](keyby="key")
    record = _order(1)
    state.insert(record)
    client = _client({("records", None): state})
    _answer(client, monkeypatch, True)
    record.tags.append("u")
    state.insert(record)
    assert _answer(client, monkeypatch, True) == _answer(client, monkeypatch, False)


# A running gateway: an order manager stamps the id the exchange gave an order it already ticked, without ticking it


class _OrderChannels(GatewayChannels):
    orders: ts[_Order] = None
    # The exchange's acknowledgement of an order, by its id
    acks: ts[_Leg] = None
    stamped: ts[_Leg] = None


@csp.node
def _stamp(orders: ts[_Order], acks: ts[_Leg]) -> ts[_Leg]:
    with csp.state():
        s_sent = {}
    if csp.ticked(orders):
        s_sent[orders.id] = orders
    if csp.ticked(acks):
        order = s_sent[acks.venue]
        order.exchange_id = f"EX-{acks.venue}"
        order.leg.price = 1.5
        return acks


class _OrderModule(GatewayModule):
    def connect(self, channels: _OrderChannels) -> None:
        orders = [_order(key) for key in range(20)]
        channels.set_channel(_OrderChannels.orders, csp.unroll(csp.const.using(T=list[_Order])(orders, delay=timedelta(milliseconds=10))))
        channels.set_state(_OrderChannels.orders, "key")
        channels.add_send_channel(_OrderChannels.acks)
        channels.set_channel(_OrderChannels.stamped, _stamp(channels.get_channel(_OrderChannels.orders), channels.get_channel(_OrderChannels.acks)))


def test_running_gateway_order_stamped_after_it_ticked(free_port, monkeypatch):
    gateway = Gateway(
        modules=[_OrderModule(), MountRestRoutes(force_mount_all=True)],
        channels=_OrderChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        client = TestClient(gateway.web_app.get_fastapi())
        for _ in range(100):
            if len(client.get("/api/v1/state/orders").json()) == 20:
                break
            time.sleep(0.1)
        before = _answer(client, monkeypatch, True, "/api/v1/state/orders")
        assert before[0] == 200 and len(json.loads(before[1])) == 20
        assert client.post("/api/v1/send/acks", json={"venue": "7"}).status_code == 200
        for _ in range(100):
            if client.get("/api/v1/last/stamped").json():
                break
            time.sleep(0.1)
        cached = _answer(client, monkeypatch, True, "/api/v1/state/orders")
        assert cached == _answer(client, monkeypatch, False, "/api/v1/state/orders") != before
        assert [row["exchange_id"] for row in json.loads(cached[1]) if row["key"] == 7] == ["EX-7"]
    finally:
        gateway.stop()


def test_nothing_is_installed_until_the_cache_serves_a_record():
    """With the row cache off, a running process's structs keep pydantic's own assignment."""
    code = """
from csp_gateway import GatewayStruct, State
from csp_gateway.server.gateway.csp import state
from csp_gateway.server.web.routes.shared import prepare_response

class R(GatewayStruct):
    x: int = 0

state.disable_state_row_cache()
s = State[R](keyby="x")
s.insert(R(x=1))
assert s._state_impl._query_encoded() is None
prepare_response(s.query(), is_list_model=True)
assert "__setattr__" not in GatewayStruct.__dict__ and "__delattr__" not in GatewayStruct.__dict__
state.enable_state_row_cache()
encoded = s._state_impl._query_encoded()
assert "__setattr__" in GatewayStruct.__dict__ and len(encoded.records) == 1
"""
    result = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
