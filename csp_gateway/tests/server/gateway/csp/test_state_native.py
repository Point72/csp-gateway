"""NativeState answers every query as DuckDBState does: the same records, in the same order, by identity."""

import gc
import json
import logging
import random
import re
import threading
import time as timer
import weakref
from datetime import UTC, date, datetime, time, timedelta, timezone
from enum import Enum, Flag, IntEnum, StrEnum
from operator import attrgetter
from typing import Annotated

import csp
import pytest
from ccflow.enums import Enum as CcflowEnum
from pydantic import ConfigDict, Field, GetPydanticSchema, PlainSerializer, field_serializer
from pydantic_core import core_schema

from csp_gateway import Filter, FilterCondition, GatewayStruct, Query
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.state import State, StateType

pytestmark = pytest.mark.skipif(state_module._store_native is None, reason="the native state store is not built")


class _Kind(Enum):
    A = 1
    B = "b"


class _Inner(GatewayStruct):
    q: int | None = None
    s: str | None = None
    when: datetime | None = None


class _InnerChild(_Inner):
    r: int = 0


class _Rec(GatewayStruct):
    name: str | None = None
    count: int | None = None
    price: float | None = None
    flag: bool | None = None
    when: datetime | None = None
    day: date | None = None
    clock: time | None = None
    kind: _Kind | None = None
    tags: list[int] = []
    span: timedelta | None = None
    inner: _Inner | None = None
    seq: int = 0
    unset: int


class _RecChild(_Rec):
    extra: int = 0


_NAMES = [None, "", "a", "A", "b", "B", "é", "e", "z", "Z", "ÿ", "Ā", "日本", "😀", "a b", "a,b", "O'Neil", "10", "9", "a\x00"]
_COUNTS = [None, 0, 1, -1, 9, 10, 2**53 + 1, 2**62, -(2**63), 2**63 - 1, 12345678901]
_PRICES = [None, 0.0, -0.0, 1.5, -2.25, 1e16, 5e-324, 0.1, 1e-300, 123.456, -1e308]
_WHENS = [
    None,
    datetime(2026, 1, 1),
    datetime(2026, 1, 1, 0, 0, 0, 1),
    datetime(1, 1, 1),
    datetime(9999, 12, 31, 23, 59, 59, 999999),
    datetime(1969, 12, 31, 23, 59, 59),
]
_DAYS = [None, date(2026, 1, 1), date(1, 1, 1), date(9999, 12, 31), date(1970, 1, 1)]
_CLOCKS = [None, time(0), time(23, 59, 59, 999999), time(12, 30)]
_FIELDS = {
    "name": _NAMES,
    "count": _COUNTS,
    "price": _PRICES,
    "flag": [None, True, False],
    "when": _WHENS,
    "day": _DAYS,
    "clock": _CLOCKS,
    "kind": [None, _Kind.A, _Kind.B],
    "tags": [[], [1, 2]],
    "span": [None, timedelta(seconds=1.5)],
}


def _record(rng: random.Random, seq: int) -> _Rec:
    kwargs = {field: rng.choice(values) for field, values in _FIELDS.items() if rng.random() < 0.9}
    if rng.random() < 0.8:
        kwargs["inner"] = _Inner(**{f: rng.choice(v) for f, v in (("q", _COUNTS[:6]), ("s", _NAMES[:8]), ("when", _WHENS[:3])) if rng.random() < 0.8})
    return _Rec(seq=seq, **kwargs)


_ATTRS = ["name", "count", "price", "flag", "when", "day", "clock", "kind", "tags", "span", "inner", "inner.q", "inner.s", "inner.when"]
_ATTRS += ["seq", "unset", "id", "timestamp", "nope", "inner.nope"]
_VALUES = [0, 1, -1, 9, 2**62, 2**64, 1.5, -0.0, 0.1, 1e16, 2.5, "a", "A", "é", "10", "1", "1.5", "true", "2026-01-01"]
_VALUES += ["2026-01-01 00:00:00", "12:30:00", "x", "O'Neil", "", "a\x00", "nan", "inf", float("nan"), float("inf")]
_WHEN_VALUES = [
    datetime(2026, 1, 1),
    datetime(2026, 1, 1, 0, 0, 0, 1),
    datetime(2026, 1, 1, tzinfo=UTC),
    datetime(2026, 1, 1, 5, tzinfo=timezone(timedelta(hours=5))),
]
_OPS = ["==", "!=", "<", "<=", ">", ">="]


def _filter(rng: random.Random) -> Filter:
    attr = rng.choice(_ATTRS)
    choice = rng.random()
    if choice < 0.6:
        by = FilterCondition(value=rng.choice(_VALUES), where=rng.choice(_OPS))
    elif choice < 0.75:
        by = FilterCondition(when=rng.choice(_WHEN_VALUES), where=rng.choice(_OPS))
    elif choice < 0.95:
        by = FilterCondition(attr=rng.choice(_ATTRS), where=rng.choice(_OPS))
    else:
        by = FilterCondition(where=rng.choice(_OPS))
    return Filter(attr=attr, by=by)


def _queries(seed: int, count: int) -> list:
    rng = random.Random(seed)
    queries = [None, Query(), Query(filters=[])]
    queries += [Query(filters=[_filter(rng) for _ in range(rng.choice([1, 1, 2, 3]))]) for _ in range(count)]
    return queries


def _pair(keyby, monkeypatch, cls=_Rec):
    """A DuckDBState and a NativeState for the same type and keyby."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    duck = State[cls](keyby=keyby)
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    native = State[cls](keyby=keyby)
    assert duck.state_type() == StateType.DUCKDB
    return duck, native


def _insert(states, records):
    for record in records:
        for state in states:
            state.insert(record)


def _same(duck, native, *queries):
    for query in queries:
        assert [id(r) for r in native.query(query)] == [id(r) for r in duck.query(query)], query


_KEYBYS = ["name", ("count",), "price", "flag", "when", "day", "clock"]
_KEYBYS += [("name", "count"), ("flag", "name"), "inner.q", ("inner.s", "day"), "id", "seq"]


@pytest.mark.parametrize(
    "keyby,value",
    [
        ("price", float("nan")),
        ("price", float("inf")),
        ("count", 2**70),
        ("when", datetime(2026, 1, 1, 5, tzinfo=timezone(timedelta(hours=5)))),
        ("name", None),
        ("inner.q", _InnerChild(q=77)),
    ],
    ids=["nan", "inf", "bigint", "aware", "subclass", "nested-subclass"],
)
def test_records_that_cannot_be_keyed_hand_the_state_to_duckdb(keyby, value, monkeypatch):
    """A record whose key the store cannot hold as DuckDB does (or a record of a subclass) hands the whole state to a
    DuckDBState built from the records so far, after which every answer is that DuckDBState's."""
    duck, native = _pair(keyby, monkeypatch)
    rng = random.Random(9)
    records = []
    for seq in range(200):
        record = _record(rng, seq)
        # Keep the DuckDB group of the odd key to the odd record, where DuckDB's pick within a group is arbitrary
        if state_module._resolve_keyby_attr(record, keyby) in (None, 77) or (keyby == "price" and record.price in (1e16, -1e308)):
            continue
        records.append(record)
    if value is None:
        odd = _RecChild(seq=999, name="odd")
    elif isinstance(value, _Inner):
        odd = _Rec(seq=999, inner=value)
    else:
        odd = _Rec(seq=999, **{keyby: value})
    queries = _queries(17, 60)
    for index, record in enumerate(records):
        if index == len(records) // 2:
            _insert((duck, native), [odd])
        _insert((duck, native), [record])
        if index in (len(records) // 3, 2 * len(records) // 3):
            _same(duck, native, *queries)
    _same(duck, native, *queries)
    assert native._state_impl._delegate is not None


def test_unreadable_filter_values_are_duckdb_answers(monkeypatch):
    """A filter column holding a value that is not exactly its type (NaN, an aware datetime, a huge int) is answered by DuckDB."""
    duck, native = _pair("name", monkeypatch)
    rng = random.Random(1)
    _insert((duck, native), [_record(rng, seq) for seq in range(100)])
    odd = [
        _Rec(name="n", price=float("nan")),
        _Rec(name="i", count=2**70),
        _Rec(name="w", when=datetime(2026, 1, 1, tzinfo=UTC)),
        _Rec(name="c", inner=_InnerChild(q=1, s="x")),
    ]
    _insert((duck, native), odd)
    for attr in ("price", "count", "when", "inner.q"):
        for where in _OPS:
            for by in (
                FilterCondition(value=1, where=where),
                FilterCondition(value="nan", where=where),
                FilterCondition(when=_WHEN_VALUES[0], where=where),
            ):
                _same(duck, native, Query(filters=[Filter(attr=attr, by=by)]))
    assert native._state_impl._shadow is not None and native._state_impl._delegate is None


def test_fallback_queries_use_one_shadow_kept_current(monkeypatch):
    """Queries the store cannot answer (a list column, mixed-type attributes, a mismatched constant) are
    DuckDB's answers, from one table made by the first of them and kept current by the next ones."""
    duck, native = _pair("name", monkeypatch)
    rng = random.Random(5)
    fallback = [
        Query(filters=[Filter(attr="tags", by=FilterCondition(value="[]", where="!="))]),
        Query(filters=[Filter(attr="count", by=FilterCondition(attr="price", where="<"))]),
        Query(filters=[Filter(attr="day", by=FilterCondition(when=datetime(2026, 1, 1), where="<"))]),
    ]
    for seq in range(300):
        _insert((duck, native), [_record(rng, seq)])
        if seq % 50 == 0:
            _same(duck, native, *fallback)
    shadow = native._state_impl._shadow
    assert shadow is not None
    _same(duck, native, *fallback)
    assert native._state_impl._shadow is shadow


class _Aliased(GatewayStruct):
    model_config = ConfigDict(serialize_by_alias=True)
    name: str = ""
    doubled: Annotated[int, PlainSerializer(lambda x: x * 2)] = 0
    hidden: int = Field(0, exclude=True)
    renamed: int = Field(0, serialization_alias="other")
    plain: int = 0


def test_selection(monkeypatch):
    """NativeState only where the knob is on, the store is built and the type and keyby are supported; otherwise today's
    choice. Only fields whose JSON is their plain value are native columns."""

    class _Enumed(GatewayStruct):
        kind: _Kind = _Kind.A
        name: str = ""

    # Restored after the test, as the knobs below are not
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", False)
    state_module.enable_native_state()
    assert state_module._USE_NATIVE_STATE
    assert State[_Rec](keyby="name").state_type() == StateType.NATIVE
    assert State[_Rec](keyby=("name", "inner.s")).state_type() == StateType.NATIVE
    for keyby in ("tags", "inner", ("name", "nope"), ("name", "name"), (), ["name"]):
        assert State[_Rec](keyby=keyby).state_type() == StateType.DUCKDB, keyby
    assert State[_Enumed](keyby="kind").state_type() == StateType.NATIVE
    assert State[_Enumed](keyby="name").state_type() == StateType.NATIVE
    columns = set(State[_Aliased](keyby="name")._state_impl._columns)
    assert columns >= {"name", "plain", "id", "timestamp"} and not {"doubled", "hidden", "renamed"} & columns
    monkeypatch.setattr(state_module, "_USE_DUCKDB_STATE", False)
    assert State[_Rec](keyby="name").state_type() == StateType.DEFAULT
    monkeypatch.setattr(state_module, "_USE_DUCKDB_STATE", True)
    store = state_module._store_native
    monkeypatch.setattr(state_module, "_store_native", None)
    assert State[_Rec](keyby="name").state_type() == StateType.DUCKDB
    monkeypatch.setattr(state_module, "_store_native", store)
    state_module.disable_native_state()
    assert State[_Rec](keyby="name").state_type() == StateType.DUCKDB
    assert StateType.NATIVE.value == 3 and "NativeState" in state_module.__all__


def test_iteration_and_repr(monkeypatch):
    duck, native = _pair("name", monkeypatch)
    _insert((duck, native), [_Rec(name=name) for name in ("b", "a", None)])
    assert [id(r) for r in native._state_impl] == [id(r) for r in duck._state_impl]
    assert repr(native) == repr(duck)


@pytest.mark.parametrize(
    "filters,levels",
    [
        ([Filter(attr="nope", by=FilterCondition(value=1)), Filter(attr="name", by=FilterCondition(attr="nope"))], ["WARNING", "WARNING"]),
        # A constant DuckDB cannot cast fails the query
        (
            [
                Filter(attr="nope", by=FilterCondition(value=1)),
                Filter(attr="count", by=FilterCondition(value="abc")),
                Filter(attr="other", by=FilterCondition(value=1)),
            ],
            ["WARNING", "WARNING", "ERROR"],
        ),
    ],
    ids=["ignored", "failing-constant"],
)
def test_logs_match(filters, levels, monkeypatch, caplog):
    duck, native = _pair("name", monkeypatch)
    _insert((duck, native), [_Rec(name="a", count=1)])
    logged, answers = [], []
    for state in (duck, native):
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger=state_module.__name__):
            answers.append([id(r) for r in state.query(Query(filters=filters))])
        # Each state's table has a name of its own
        logged.append([(r.levelname, re.sub(r"_Rec_\d+", "_Rec_", r.getMessage())) for r in caplog.records])
    assert answers[0] == answers[1] and logged[0] == logged[1]
    assert [level for level, _ in logged[0]] == levels


def _next_inserts(inserts):
    """For each insert, the index of the next insert of the same key (or the end)."""
    following, last = [len(inserts)] * len(inserts), {}
    for index, record in enumerate(inserts):
        if record.name in last:
            following[last[record.name]] = index
        last[record.name] = index
    return following


def _check_snapshot(result, inserts, following, select):
    """``result`` is the state after some prefix of ``inserts`` (each record's ``seq`` is its index), filtered by ``select``.

    The prefix ends after the newest record in ``result`` and before any of its records was replaced.
    """
    low = max((r.seq for r in result), default=-1) + 1
    high = min((following[r.seq] for r in result), default=len(inserts))
    ids = [id(r) for r in result]
    latest = {}
    for record in inserts[:low]:
        latest[record.name] = record
    for end in range(low, high + 1):
        if end > low:
            latest[inserts[end - 1].name] = inserts[end - 1]
        if [id(latest[k]) for k in sorted(latest) if select(latest[k])] == ids:
            return
    raise AssertionError(f"not a snapshot: {[(r.name, r.seq) for r in result]}")


@pytest.mark.parametrize("fallback", [False, True], ids=["native", "fallback"])
def test_queries_racing_inserts_see_snapshots(fallback, monkeypatch):
    """Readers querying (unfiltered and filtered) while a writer adds and replaces records only ever see the state after
    some prefix of the writer's inserts; with ``fallback`` the readers' filter is DuckDB's, and the first of them makes
    the shadow table while the writer runs."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Rec](keyby="name")
    rng = random.Random(4)
    names = [f"k{i:03d}" for i in range(150)]
    inserts = [_Rec(name=rng.choice(names[: 20 + seq // 10]), seq=seq, flag=rng.random() < 0.5, tags=rng.choice([[], [1, 2]])) for seq in range(1300)]
    following = _next_inserts(inserts)
    if fallback:
        query, select = Query(filters=[Filter(attr="tags", by=FilterCondition(value="[1,2]"))]), (lambda r: r.tags == [1, 2])
    else:
        query, select = Query(filters=[Filter(attr="flag", by=FilterCondition(value=1.0))]), (lambda r: r.flag is True)
    done = threading.Event()
    errors, results = [], []

    def read(seed):
        reader_rng = random.Random(seed)
        try:
            while not done.is_set():
                filtered = reader_rng.random() < 0.6
                result = state.query(query if filtered else None)
                results.append((filtered, result))
        except Exception as error:  # noqa: BLE001
            errors.append(error)

    readers = [threading.Thread(target=read, args=(seed,)) for seed in range(4)]
    for reader in readers:
        reader.start()
    for record in inserts:
        state.insert(record)
        if record.seq % 20 == 0:
            # Let the readers in
            timer.sleep(0.001)
    done.set()
    for reader in readers:
        reader.join(timeout=60)
    assert not errors, errors[0]
    assert len(results) > 10
    for filtered, result in results:
        _check_snapshot(result, inserts, following, select if filtered else (lambda r: True))
    _check_snapshot(state.query(None), inserts, following, lambda r: True)
    assert (state._state_impl._shadow is not None) == fallback


def test_failing_native_selection_falls_back_to_duckdb(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("introspection failed")

    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    monkeypatch.setattr(state_module, "_native_columns", fail)
    state = State[_Rec](keyby="name")
    assert state.state_type() == StateType.DUCKDB
    state.insert(_Rec(name="a"))
    assert [r.name for r in state.query()] == ["a"]


def test_fields_differing_only_in_case_fail_as_duckdb_does(monkeypatch):
    class _Cased(GatewayStruct):
        a: int = 0
        A: int = 0

    raised = []
    for native in (False, True):
        monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", native)
        with pytest.raises(Exception) as info:
            State[_Cased](keyby="a")
        raised.append((type(info.value), str(info.value)))
    assert raised[0] == raised[1]


class _Token:
    """A value nothing but its record refers to, to see when the record is freed."""


class _Held(GatewayStruct):
    key: int = 0
    tags: list[int] = []
    payload: object = None


class _HeldChild(_Held):
    pass


_Held.omit_from_lookup()
_HeldChild.omit_from_lookup()


def _freed(make):
    """Whether the token of the record ``make`` returns is freed once the caller lets go of it."""
    token = _Token()
    ref = weakref.ref(token)
    make(token)
    del token
    gc.collect()
    return ref() is None


def test_handed_over_state_keeps_one_record_per_key(monkeypatch):
    """After a hand-over to DuckDB, a state never queried keeps only the latest record of each key, as DuckDBState does."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Held](keyby="key")
    state.insert(_HeldChild(key=0))

    def replaced(token):
        state.insert(_Held(key=1, payload=token))
        for _ in range(3):
            state.insert(_Held(key=1))

    assert _freed(replaced)
    assert [type(r) for r in state.query()] == [_HeldChild, _Held]


def test_hand_over_lets_go_of_the_native_state(monkeypatch):
    """Once a DuckDBState holds the state, nothing the native store or its DuckDB fallback table kept pins a replaced record."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    state = State[_Held](keyby="key")
    # The store does not read list columns, so this is DuckDB's answer
    by_kind = Query(filters=[Filter(attr="tags", by=FilterCondition(value="x", where="!="))])

    def replaced(token):
        state.insert(_Held(key=1, payload=token))
        # A query the store cannot answer loads the record into the fallback table
        assert len(state.query(by_kind)) == 1
        tables.append(state._state_impl._shadow._table_name)
        state.insert(_Held(key=1))
        state.insert(_HeldChild(key=2))
        assert len(state.query(by_kind)) == 2

    tables = []
    assert _freed(replaced)
    assert state._state_impl._delegate is not None
    # Nor is the fallback table kept in DuckDB
    tables_left = state_module._get_duckdb_cursor().sql("SELECT table_name FROM duckdb_tables()").fetchall()
    assert (tables[0],) not in tables_left


def test_failed_flush_during_hand_over_loses_no_other_record(monkeypatch):
    """A record that fails to load while the state is handed over is logged, as an insert into DuckDBState would be,
    and the records around it are all kept: answers are those of a DuckDBState given the same inserts."""
    state_module.modify_buffer_threshold(1)
    try:
        duck, native = _pair("name", monkeypatch)
        bad = _Rec(name="bad")
        # Assigned without validation, so encoding it raises
        bad.timestamp = "2020-01-01"
        records = [_Rec(name="a"), _RecChild(name="child"), _Rec(name="b"), bad, _Rec(name="c")]
        _insert((duck, native), records)
        _same(duck, native, None)
        assert [r.name for r in native.query()] == ["a", "b", "c", "child"]
    finally:
        state_module.restore_buffer_threshold()


# Enum fields: a column of the JSON each member is written as, ordered and compared as DuckDB's VARCHAR


class _Side(Enum):
    BUY = "buy"
    SELL = "sell"
    OFFER = "sell"  # noqa: PIE796 -- an alias


class _Mixed(Enum):
    ONE = 1
    B = "b"
    HALF = 1.5
    YES = True  # an alias of ONE: True == 1
    TEN = 10
    TEN_STR = "10"  # written as TEN is, so both are DuckDB's answers
    NOTHING = None
    PAIR = (1, 2)
    UPPER = "B"


class _Level(IntEnum):
    LOW = 1
    MID = 5
    HIGH = 10
    TOP = 200


class _Code(StrEnum):
    ALPHA = "alpha"
    ALPHA_UPPER = "Alpha"
    EMPTY = ""
    ACCENT = "é"


class _Perm(Flag):
    R = 1
    W = 2
    X = 4


class _CspSide(csp.Enum):
    BID = 0
    ASK = 1
    CROSS = 2


class _Venue(CcflowEnum):
    NYSE = CcflowEnum.auto()
    LSE = CcflowEnum.auto()
    ARCA = CcflowEnum.auto()


def _by_name_schema(source, handler):
    """main's enum-by-name serialization (#405) for one enum type: a union validator and a name serializer."""
    schema = handler(source)
    members = source.__members__
    values = {member.value for member in members.values() if isinstance(member.value, str)}
    names = {name: member for name, member in members.items() if name not in values}
    choices = [schema]
    if names:
        choices.append(
            core_schema.no_info_after_validator_function(
                lambda value: names.get(value, value) if isinstance(value, str) else value, core_schema.literal_schema(list(names))
            )
        )
    return core_schema.union_schema(
        choices,
        serialization=core_schema.plain_serializer_function_ser_schema(
            attrgetter("name"),
            info_arg=False,
            when_used="json-unless-none",
            return_schema=core_schema.literal_schema(list(dict.fromkeys(member.name for member in members.values()))),
        ),
    )


_ByName = GetPydanticSchema(_by_name_schema)


class _Leg(GatewayStruct):
    side: _Side | None = None
    level: _Level | None = None


class _Order(GatewayStruct):
    name: str | None = None
    side: _Side | None = None
    mixed: _Mixed | None = None
    level: _Level | None = None
    code: _Code | None = None
    perm: _Perm | None = None
    csp_side: _CspSide | None = None
    venue: _Venue | None = None
    named_side: Annotated[_Side, _ByName] | None = None
    named_level: Annotated[_Level, _ByName] | None = None
    sides: list[_Side] = []
    leg: _Leg | None = None
    seq: int = 0
    unset_side: _Side


class _ByNameOrder(GatewayStruct):
    """A struct as main writes every enum (by name), keyed and filtered on its enums."""

    side: Annotated[_Side, _ByName] | None = None
    level: Annotated[_Level, _ByName] | None = None
    code: Annotated[_Code, _ByName] | None = None
    venue: _Venue | None = None
    seq: int = 0


_ENUM_FIELDS = {
    "name": ["a", "b", "1", "10", "buy", "BUY", "sell", "alpha", "é", None],
    "side": [None, _Side.BUY, _Side.SELL, _Side.OFFER],
    "mixed": [None, *_Mixed],
    "level": [None, *_Level],
    "code": [None, *_Code],
    "perm": [None, *_Perm],
    "csp_side": [None, *_CspSide],
    "venue": [None, *_Venue],
    "named_side": [None, *_Side],
    "named_level": [None, *_Level],
    "sides": [[], [_Side.BUY, _Side.SELL]],
}
# Values a record can hold that are not one of its field's members, assigned without validation: a combination of
# flags, another enum's member, a raw value. (Not one written as a member is, which DuckDB would group with it, nor
# one the field's serializer fails on.)
_ODD_VALUES = {
    "side": [_Level.LOW, _Code.ALPHA],
    "level": [_Side.BUY],
    "perm": [_Perm.R | _Perm.W, _Perm.W | _Perm.X],
    "csp_side": [_Venue.NYSE],
    "named_side": [_Level.MID],
}
_ENUM_ATTRS = [*_ENUM_FIELDS, "leg.side", "leg.level", "seq", "unset_side", "leg"]
_ENUM_VALUES = ["buy", "BUY", "sell", "SELL", "b", "B", "1", "10", "5", "200", "1.5", "true", "alpha", "Alpha", "", "é", "R", "W", "3", "BID"]
_ENUM_VALUES += ["ASK", "NYSE", "0", "2", "LOW", "HIGH", "[1,2]", 0, 1, 2, 5, 10, 200, 1.5, -1, _Side.BUY, _Level.MID, _Code.ALPHA, _CspSide.ASK]


def _leg(rng: random.Random) -> _Leg | None:
    if rng.random() < 0.2:
        return None
    return _Leg(**{f: rng.choice(v) for f, v in (("side", _ENUM_FIELDS["side"]), ("level", _ENUM_FIELDS["level"])) if rng.random() < 0.8})


def _order(rng: random.Random, seq: int, odd: bool) -> _Order:
    record = _Order(seq=seq, leg=_leg(rng), **{field: rng.choice(values) for field, values in _ENUM_FIELDS.items() if rng.random() < 0.85})
    if odd and rng.random() < 0.05:
        field = rng.choice(list(_ODD_VALUES))
        record.__dict__[field] = rng.choice(_ODD_VALUES[field])
        record.__pydantic_fields_set__.add(field)
    return record


def _enum_filter(rng: random.Random) -> Filter:
    attr = rng.choice(_ENUM_ATTRS)
    choice = rng.random()
    if choice < 0.75:
        by = FilterCondition(value=rng.choice(_ENUM_VALUES), where=rng.choice(_OPS))
    elif choice < 0.8:
        by = FilterCondition(when=datetime(2026, 1, 1), where=rng.choice(_OPS))
    else:
        by = FilterCondition(attr=rng.choice(_ENUM_ATTRS), where=rng.choice(_OPS))
    return Filter(attr=attr, by=by)


def _enum_queries(seed: int, count: int) -> list:
    rng = random.Random(seed)
    return [None] + [Query(filters=[_enum_filter(rng) for _ in range(rng.choice([1, 1, 2]))]) for _ in range(count)]


_ENUM_KEYBYS = ["side", "level", "code", "perm", "csp_side", "venue"]
_ENUM_KEYBYS += ["named_side", "named_level", ("level", "name")]
_ENUM_KEYBYS += [("venue", "csp_side", "name"), ("name", "side", "seq"), "leg.side", ("leg.level", "named_side")]


def _by_name_order(rng: random.Random, seq: int) -> _ByNameOrder:
    fields = {"side": [None, *_Side], "level": [None, *_Level], "code": [None, *_Code], "venue": [None, *_Venue]}
    return _ByNameOrder(seq=seq % 300, **{f: rng.choice(v) for f, v in fields.items() if rng.random() < 0.9})


_DIFFERENTIAL = [(_Rec, keyby, False) for keyby in _KEYBYS] + [(_Order, keyby, odd) for keyby in _ENUM_KEYBYS for odd in (False, True)]


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.parametrize("threshold", [None, 7])
@pytest.mark.parametrize("cls,keyby,odd", _DIFFERENTIAL, ids=[f"{cls.__name__}-{keyby}-{odd}" for cls, keyby, odd in _DIFFERENTIAL])
def test_differential_queries(cls, keyby, odd, threshold, monkeypatch):
    """Seeded inserts and seeded queries give the same records in the same order as DuckDBState, on the empty state,
    between inserts and across the buffer threshold. Inserts make new keys and overwrites, with None and unset values,
    non-ASCII strings and extreme numbers and dates; queries use every operator against values of every kind, `when`,
    other attributes and unknown attributes. Enum keys and filters cover Enum with str, int, float, bool, None, tuple and
    colliding values, IntEnum, StrEnum, Flag, csp.Enum, ccflow's Enum, names written by main's serializer, nested enums
    and lists of enums. With ``odd`` values (flag combinations, other enums' members) the store hands those
    queries, or the whole state, to DuckDB; otherwise every record is keyable and nothing is handed over."""
    if threshold:
        state_module.modify_buffer_threshold(threshold)
    try:
        duck, native = _pair(keyby, monkeypatch, cls)
        assert native.state_type() == StateType.NATIVE
        seed = hash(str(keyby)) % 1000
        queries = _queries(seed, 120) if cls is _Rec else _enum_queries(seed, 150)
        _same(duck, native, *queries)
        rng = random.Random(7)
        seq = 0
        for batch in (1, 40, 200, 300):
            for _ in range(batch):
                if cls is _Rec:
                    record = _record(rng, seq)
                else:
                    # Few distinct keys, so many inserts replace a record
                    record = _order(rng, seq % 400 if isinstance(keyby, tuple) and "seq" in keyby else seq, odd)
                seq += 1
                _insert((duck, native), [record])
            _same(duck, native, *queries)
        if not odd:
            assert native._state_impl._delegate is None
    finally:
        state_module.restore_buffer_threshold()


def _native_queries(attrs, values, others) -> list:
    rng = random.Random(13)
    queries = [None, Query()]
    for attr in attrs:
        for value in values:
            for where in _OPS:
                queries.append(Query(filters=[Filter(attr=attr, by=FilterCondition(value=value, where=where))]))
        for other in others:
            queries.append(Query(filters=[Filter(attr=attr, by=FilterCondition(attr=other, where=rng.choice(_OPS)))]))
    return queries


_NATIVE = [
    (
        _Rec,
        ("name", "count"),
        _record,
        [
            *_native_queries(["count", "seq", "inner.q"], [0, 1, 9, 2**62, 100], ["count"]),
            *_native_queries(["price"], [0.1, -0.0, 1e16, 2], []),
            *_native_queries(["name", "inner.s"], ["a", "é", "O'Neil"], ["name"]),
            *[Query(filters=[Filter(attr="when", by=FilterCondition(when=when, where=">="))]) for when in _WHEN_VALUES[:2]],
            Query(filters=[Filter(attr="nope", by=FilterCondition(value=1))]),
        ],
    ),
    # Not `mixed`, some of whose members are DuckDB's to answer
    (
        _Order,
        ("level", "venue", "name"),
        lambda rng, seq: _order(rng, seq, odd=False),
        _native_queries(
            ["side", "level", "code", "perm", "csp_side", "venue", "named_side", "named_level", "leg.side", "unset_side"],
            _ENUM_VALUES,
            ["name", "side", "named_level", "leg.level"],
        ),
    ),
    # Every enum written by name, as on main
    *[
        (
            _ByNameOrder,
            keyby,
            _by_name_order,
            _native_queries(["side", "level", "code", "venue"], ["BUY", "buy", "HIGH", "10", "ALPHA", "alpha", "LSE", 1, 10, ""], ["side"]),
        )
        for keyby in ("side", ("level", "venue"), "code", "seq")
    ],
]


@pytest.mark.parametrize("cls,keyby,make,queries", _NATIVE, ids=["plain", "enum", *[f"by-name-{i}" for i in range(4)]])
def test_native_queries_never_load_duckdb(cls, keyby, make, queries, monkeypatch):
    """Unfiltered queries, filters comparing native columns to values (for enums, of every kind) and to other columns
    of their type: DuckDBState's answers, without loading anything into DuckDB."""
    duck, native = _pair(keyby, monkeypatch, cls)
    rng = random.Random(11)
    _insert((duck, native), [make(rng, seq) for seq in range(600)])
    expected = [duck.query(query) for query in queries]

    def no_duckdb(*args):
        raise AssertionError("DuckDB was used")

    if cls is _Rec:
        # Constants of a column's own type are not cast by DuckDB either
        monkeypatch.setattr(state_module, "_get_duckdb_cursor", no_duckdb)
    monkeypatch.setattr(state_module.DuckDBState, "__init__", no_duckdb)
    for query, records in zip(queries, expected):
        assert [id(r) for r in native.query(query)] == [id(r) for r in records], query
    assert native._state_impl._shadow is None and native._state_impl._delegate is None


def test_enum_columns_hold_what_duckdb_holds(monkeypatch):
    """Each member is held as the text of its JSON, as DuckDB's VARCHAR column holds it: its name, as a struct writes
    an enum. Lists of enums are not columns."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    impl = State[_Order](keyby="name")._state_impl
    columns = state_module._enum_values(_Order, impl._schema, state_module._native_columns(_Order, impl._schema))
    held = {name: {member: value for member, value in column[4] if member is not None} for name, column in columns.items() if column[4]}
    # None is held, as NULL, where it is written as null
    assert all((None, None) in column[4] for column in columns.values() if column[4])
    enums = {
        "side": _Side,
        "mixed": _Mixed,
        "level": _Level,
        "code": _Code,
        "perm": _Perm,
        "csp_side": _CspSide,
        "venue": _Venue,
        "named_side": _Side,
    }
    assert {name: held[name] for name in enums} == {name: {member: member.name for member in enum} for name, enum in enums.items()}
    assert held["leg.side"] == held["side"]
    assert "sides" not in held and "sides" not in impl._columns
    assert {"side", "level", "csp_side", "named_side", "leg.side", "unset_side"} <= set(impl._columns)


class _Served(GatewayStruct):
    name: str = ""
    tagged: _Side | None = None
    informed: Annotated[_Side, PlainSerializer(lambda v, info: f"{v.name}:{info.mode}", when_used="json")] | None = None
    nulled: Annotated[_Side | None, PlainSerializer(lambda v: "none" if v is None else v.value)] = None
    plain: Annotated[_Side, PlainSerializer(lambda v: v.value.upper(), when_used="json-unless-none")] | None = None
    declared: _CspSide = _CspSide.BID

    @field_serializer("tagged")
    def _tag(self, value):
        return f"{self.name}-{value}"


def test_enum_fields_not_written_by_member_alone_are_duckdb_answers(monkeypatch):
    """An enum field whose JSON a serializer could write from more than the member (a field serializer, one taking
    serialization info) is not a column: keys stay DuckDBState, filters are DuckDB's. Where None is not written as
    null, or cannot be written at all, a record holding None is DuckDB's to answer."""
    monkeypatch.setattr(state_module, "_USE_NATIVE_STATE", True)
    for keyby in ("tagged", "informed"):
        assert State[_Served](keyby=keyby).state_type() == StateType.DUCKDB, keyby
    for keyby in ("plain", "nulled", "declared"):
        duck, native = _pair(keyby, monkeypatch, _Served)
        assert native.state_type() == StateType.NATIVE
        assert not {"tagged", "informed"} & set(native._state_impl._columns)
        _insert(
            (duck, native),
            [_Served(name=str(i), tagged=side, informed=side, nulled=side, plain=side) for i, side in enumerate([_Side.BUY, _Side.SELL, None])],
        )
        for attr in ("tagged", "informed", "nulled", "plain"):
            for value in ("buy", "BUY", "0-Side.BUY", "BUY:json", "none", "SELL"):
                _same(duck, native, *[Query(filters=[Filter(attr=attr, by=FilterCondition(value=value, where=where))]) for where in _OPS])
    # csp.Enum's serializer fails on None, as does DuckDBState's load of a batch holding a record with one (a record
    # it cannot write is otherwise one of the documented differences, so both see it in their first batch here)
    duck, native = _pair("name", monkeypatch, _Served)
    for batch in ([_CspSide.ASK, None], [_CspSide.BID]):
        for side in batch:
            record = _Served(name=str(side))
            record.__dict__["declared"] = side
            _insert((duck, native), [record])
        _same(duck, native, *[Query(filters=[Filter(attr="declared", by=FilterCondition(value="BID", where=where))]) for where in _OPS])


class _Cents(GatewayStruct):
    sym: str = ""
    px: float = 0.0

    def to_json(self, default_fn=None):
        data = json.loads(super().to_json(default_fn))
        data["px"] = data["px"] * 100
        return json.dumps(data)


class _Lenient:
    """An Annotated marker replacing a field's validation by a plain function, with no serializer."""

    def __get_pydantic_core_schema__(self, source, handler):
        return core_schema.no_info_plain_validator_function(lambda v: int(float(v)))


class _Loose(GatewayStruct):
    key: str = ""
    qty: Annotated[int, _Lenient()] = 0


def _filters(attrs, value, wheres=_OPS) -> list:
    return [Query(filters=[Filter(attr=attr, by=FilterCondition(value=value, where=where))]) for attr in attrs for where in wheres]


@pytest.mark.parametrize(
    "cls,keyby,records,queries",
    [
        (
            _Aliased,
            "name",
            lambda: [_Aliased(name=str(i), doubled=i, hidden=i, renamed=i, plain=i) for i in range(20)],
            _filters(["doubled", "hidden", "renamed", "plain"], 5),
        ),
        (_Cents, "sym", lambda: [_Cents(sym=sym, px=px) for sym, px in [("a", 1.0), ("b", 50.0), ("c", 200.0)]], [None, *_filters(["px"], 100)]),
        (
            _Loose,
            "key",
            lambda: [_Loose(key=key, qty=qty) for key, qty in [("a", "3.0"), ("b", 1), ("a", "4")]],
            [None, *_filters(["qty"], 2, [">"])],
        ),
        (
            _Order,
            "mixed",
            lambda: [_Order(mixed=mixed, seq=seq) for seq, mixed in enumerate([_Mixed.TEN, _Mixed.TEN_STR, _Mixed.B])],
            [f for seq in range(3) for f in _filters(["seq"], seq, ["=="])],
        ),
    ],
    ids=["serialized-fields", "own-to-json", "plain-validator", "members-written-alike"],
)
def test_struct_shapes_answer_as_duckdb_does(cls, keyby, records, queries, monkeypatch):
    """DuckDBState's answers for fields whose JSON is not their plain value (a serializer, an exclusion, an alias used for
    output), a struct with its own `to_json` (DuckDBState reads its columns from that JSON), a field validated by a plain
    function, and two enum members written as the same text (two keys to DuckDBState, one group in its table)."""
    duck, native = _pair(keyby, monkeypatch, cls)
    _insert((duck, native), records())
    _same(duck, native, *queries)
