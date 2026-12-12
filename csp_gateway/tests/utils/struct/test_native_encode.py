"""The native struct encoder against pydantic: the bytes must be identical, or the encoder must decline."""

import math
import random
import struct
import sys
from datetime import UTC, date, datetime, time, timedelta, timezone
from enum import Enum, IntEnum, StrEnum
from operator import attrgetter
from typing import Annotated, Any, get_args, get_origin
from zoneinfo import ZoneInfo

import csp
import numpy
import pytest
from pydantic import BaseModel, ConfigDict, Field, GetPydanticSchema, PlainSerializer, RootModel, computed_field, create_model
from pydantic_core import core_schema

from csp_gateway import GatewayStruct
from csp_gateway.server.gateway.csp import state
from csp_gateway.server.web import prepare_response
from csp_gateway.utils.struct import base
from csp_gateway.utils.struct.base import type_adapter_for

encode = base._encode_native
#: Marks a test of the encoder itself; every other test checks the public contract, which holds with or without it.
needs_encoder = pytest.mark.skipif(encode is None, reason="the csp_gateway.csp_gateway extension is not built")
# Values the encoder declines are often ones pydantic warns about.
pytestmark = pytest.mark.filterwarnings("ignore:Pydantic serializer warnings:UserWarning")


def _reference(records):
    """What every record dumped on its own gives, which `_dump_json_list` has to match."""
    return b"[" + b",".join(type_adapter_for(r).dump_json(r) for r in records) + b"]"


def _outcome(dump, records):
    try:
        return dump(records)
    except Exception as err:  # noqa: BLE001
        return type(err)


def _plan(cls):
    """The encoder's plan for ``cls``, or None, as there always is without the encoder."""
    return None if encode is None else cls._native_plan()


def _native(records):
    """The encoder's own bytes for ``records``, or None where it declines them."""
    plan = _plan(type(records[0]))
    if plan is None:
        return None
    body = encode.dump(plan, list(records))
    return None if body is None else b"[" + body + b"]"


def _filled(records, declined=None):
    """The rows `state._fill_rows` writes for ``records``, as one array; with ``declined``, first asserts which of the
    records the encoder leaves to `_dump_records` when it writes them straight into the rows."""
    if declined is not None:
        snapshot = state._rows_native.RowStore().snapshot(numpy.arange(len(records), dtype=numpy.int64))
        assert bool(encode.fill(_plan(type(records[0])), snapshot, list(range(len(records))), list(records))) == declined
    snapshot = state._rows_native.RowStore().snapshot(numpy.arange(len(records), dtype=numpy.int64))
    state._fill_rows(snapshot, list(range(len(records))), list(records))
    return snapshot.assemble(prefix=b"[", suffix=b"]")


def assert_native(records):
    """The encoder writes ``records`` itself, exactly as pydantic does, also straight into a state's rows; without it,
    the fallback still does."""
    if encode is not None:
        assert _native(records) == _reference(records)
        assert _filled(records, declined=False) == _reference(records)
    assert type(records[0])._dump_json_list(records) == _reference(records)


def _without_encoder(records):
    """What `_dump_json_list` gives with the encoder switched off, as it did before there was one."""
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(base, "_encode_native", None)
        return _outcome(type(records[0])._dump_json_list, records)


def assert_declined(records, matches_reference=True):
    """The encoder leaves ``records`` to the pydantic path, so the result is that path's, error included."""
    assert _native(records) is None
    outcome = _outcome(type(records[0])._dump_json_list, records)
    assert outcome == _without_encoder(records)
    if state._rows_native is not None:
        # Written into a state's rows, the records the encoder leaves are dumped as `_dump_json_list` dumps them
        assert _outcome(_filled, records) == outcome
    if matches_reference:
        assert outcome == _outcome(_reference, records)


@needs_encoder
def test_encoder_agrees_with_installed_pydantic():
    assert base._encodes_like_pydantic()


class _Color(Enum):
    RED = 1
    BLUE = "blue"


class _Level(IntEnum):
    LOW = 1
    HIGH = 2


class _Side(StrEnum):
    BUY = "buy"
    SELL = "sell"


class _CspSide(csp.Enum):
    BID = 1
    ASK = 2


class _FloatEnum(Enum):
    HALF = 0.5


def _names(source, handler):
    # A field's own name serializer, the shape csp_gateway gives every enum field, under which it adds its own.
    schema = handler(source)
    source = get_args(source)[0] if get_origin(source) is Annotated else source
    return core_schema.union_schema(
        [schema],
        serialization=core_schema.plain_serializer_function_ser_schema(
            attrgetter("name"), info_arg=False, when_used="json-unless-none", return_schema=core_schema.literal_schema([m.name for m in source])
        ),
    )


_ColorByName = Annotated[_Color, GetPydanticSchema(_names)]


class _Child(GatewayStruct):
    q: int
    when: datetime


class _Plain(BaseModel):
    z: int = 1
    tags: list[str] = []


class _Wide(GatewayStruct):
    i: int
    f: float
    s: str
    b: bool
    dt: datetime
    d: date
    t: time
    td: timedelta
    color: _Color
    level: _Level
    side: _Side
    csp_side: _CspSide
    by_name: _ColorByName
    maybe: float | None = None
    declared: str = "default"
    ints: list[int]
    nested: list[list[int | None]]
    mapping: dict[str, float]
    child: _Child
    children: list[_Child] = []
    plain: _Plain = _Plain()
    anything: Any = None
    hidden: str = Field(default="secret", exclude=True)


def _assigned(record, **values):
    """``record`` with ``values`` assigned, unvalidated."""
    for name, value in values.items():
        setattr(record, name, value)
    return record


def _wide(**overrides):
    values = {
        "i": -(2**63),
        "f": -0.0,
        "s": 'q"\\\n\x00é😀 ',
        "b": True,
        "dt": datetime(2026, 1, 2, 3, 4, 5, 6, tzinfo=timezone(timedelta(hours=-5, minutes=-30))),
        "d": date(999, 1, 1),
        "t": time(23, 59, 59, 999999),
        "td": timedelta(days=-1, microseconds=1),
        "color": _Color.BLUE,
        "level": _Level.HIGH,
        "side": _Side.SELL,
        "csp_side": _CspSide.ASK,
        "by_name": _Color.RED,
        "ints": [2**63 - 1, 0],
        "nested": [[1, None], []],
        "mapping": {"a": math.inf, "": 1e16, "\t": 5e-324},
        "child": _Child(q=1, when=datetime(2020, 1, 1)),
        "children": [_Child.from_field_values(q=2), _Child(when=datetime(2020, 1, 1, tzinfo=UTC))],
        "plain": _Plain(z=3, tags=["x"]),
        "anything": {"k": [1, 2.5, None, True, "s", {"n": -1e-7}, (1, math.nan)]},
    }
    values.update(overrides)
    return _Wide(**values)


class _Floats(GatewayStruct):
    f: float


class _Ints(GatewayStruct):
    i: int


class _Text(GatewayStruct):
    s: str
    keys: dict[str, int] = {}


class _Stamped(GatewayStruct):
    a: int = 0


class _Temporal(GatewayStruct):
    dt: datetime = None
    d: date = None
    t: time = None
    td: timedelta = None


class _EpochInts(GatewayStruct):
    model_config = ConfigDict(ser_json_temporal="seconds")
    a: int


class _Loose(GatewayStruct):
    anything: Any = None


_FLOATS = [1e16, 1e15, 1e17, 1e21, 1e22, 1e-5, 1e-7, 5e-324, 2.2250738585072014e-308, sys.float_info.max, 0.1 + 0.2, 1 / 3, -1.5e300, 2.0**53 + 1]
_TIMESTAMPS = [
    datetime(2026, 1, 1),
    datetime(2026, 1, 1, 0, 0, 0, 1),
    datetime(1, 1, 1),
    datetime(9999, 12, 31, 23, 59, 59, 999999),
    datetime(2026, 1, 1, tzinfo=UTC),
    datetime(2026, 1, 1, 0, 30, tzinfo=timezone(timedelta(hours=5, minutes=30))),
    datetime(2026, 1, 1, tzinfo=timezone(-timedelta(minutes=30))),
    datetime(2026, 1, 1, tzinfo=timezone(timedelta(seconds=1, microseconds=1))),
    datetime(2024, 2, 29, 23, 0, tzinfo=timezone(timedelta(hours=-23, minutes=-59))),
    None,
]
_TEMPORALS = [
    {"dt": datetime(2026, 1, 1, 1, 2, 3)},
    {"dt": datetime(2026, 1, 1, tzinfo=UTC)},
    {"dt": datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=-3, seconds=-30)))},
    {"dt": datetime(5, 1, 1, tzinfo=timezone(timedelta(hours=23, minutes=59)))},
    {"d": date(1, 1, 1), "t": time(0, 0)},
    {"t": time(12, 0, 0, 1)},
    {"td": timedelta.max},
    {"td": timedelta.min},
    {"td": timedelta(microseconds=-1)},
    {"td": timedelta(days=106751991, seconds=1)},
    {"dt": datetime(2026, 1, 1, tzinfo=timezone(type("Delta", (timedelta,), {})(hours=1)))},
]


@pytest.mark.parametrize(
    "records",
    [
        pytest.param([_wide()], id="every_kind"),
        pytest.param([_wide(), _Wide.from_field_values(), _Wide(i=1)], id="unset_combinations"),
        pytest.param([_wide(maybe=None, anything=None, children=[])], id="explicit_none"),
        pytest.param([_Wide.from_field_values(id=None, timestamp=None)], id="explicit_none_identity"),
        pytest.param([_assigned(_wide(), child=None, plain=None)], id="nested_struct_none"),
        pytest.param([_wide(by_name=_Color.BLUE, color=_Color.RED, level=_Level.LOW, side=_Side.BUY, csp_side=_CspSide.BID)], id="enum_members"),
        pytest.param([_Wide.model_construct(i=1, f=2.0)], id="model_construct"),
        # A None is written as null before an enum serializer could see it.
        pytest.param([_assigned(_wide(), csp_side=None, by_name=None)], id="enum_none"),
        *(pytest.param([_Floats(f=value), _Floats(f=-value)], id=f"float_{value!r}") for value in _FLOATS),
        pytest.param([_Ints(i=2**63 - 1), _Ints(i=-(2**63))], id="int_bounds"),
        pytest.param([_Text(s="".join(map(chr, range(128))) + "\u0080ÿ  ﻿\U0010ffff", keys={'\x01"\\': 1, "日本": 2})], id="strings"),
        *(pytest.param([_Stamped(timestamp=timestamp)], id=f"naive_utc_timestamp_{index}") for index, timestamp in enumerate(_TIMESTAMPS)),
        *(pytest.param([_Temporal(**values)], id=f"temporal_{index}") for index, values in enumerate(_TEMPORALS)),
        # Its timestamp goes through `_serialize_timestamp`, which writes ISO whatever the config.
        pytest.param([_EpochInts(a=1), _EpochInts(a=2, timestamp=datetime(2026, 1, 1, tzinfo=UTC))], id="epoch_config_without_temporals"),
        pytest.param([_Loose(anything=[{"a": (1, [None, 2.5])}, -0.0, "x", False, 2**63 - 1])], id="any"),
        pytest.param([_Loose(anything=[[[[]]]] * 2)], id="any_nested_lists"),
    ],
)
def test_native(records):
    assert_native(records)


class _SubChild(_Child):
    extra: int = 0


class _FloatSub(float):
    pass


class _StrSub(str):
    pass


@pytest.mark.parametrize(
    "records",
    [
        pytest.param([_Ints(i=2**63)], id="int_beyond_64_bits"),
        pytest.param([_Ints(i=-(2**100))], id="int_far_beyond_64_bits"),
        pytest.param([_Text(s="a\ud800b")], id="lone_surrogate"),
        pytest.param([_Text(s="", keys={"\udfff": 1})], id="lone_surrogate_key"),
        pytest.param([_assigned(_Stamped(), timestamp=datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1))))], id="timestamp_before_year_1"),
        pytest.param(
            [_assigned(_Stamped(), timestamp=datetime(9999, 12, 31, 23, tzinfo=timezone(timedelta(hours=-2))))], id="timestamp_after_year_9999"
        ),
        pytest.param([_assigned(_Stamped(), timestamp=datetime(2026, 7, 1, tzinfo=ZoneInfo("America/New_York")))], id="timestamp_zoneinfo"),
        pytest.param([_assigned(_Stamped(), timestamp="2026-01-01")], id="timestamp_string"),
        pytest.param([_assigned(_Temporal(), dt=datetime(2026, 1, 1, tzinfo=timezone(timedelta(microseconds=1))))], id="sub_second_offset"),
        pytest.param([_assigned(_Temporal(), dt=datetime(2026, 1, 1, tzinfo=ZoneInfo("Europe/London")))], id="zoneinfo"),
        pytest.param([_assigned(_Temporal(), t=time(1, 0, tzinfo=UTC))], id="aware_time"),
        pytest.param([_assigned(_Temporal(), d=datetime(2026, 1, 1))], id="datetime_as_date"),
        pytest.param([_assigned(_wide(), color="blue")], id="enum_value"),
        *(
            pytest.param([_assigned(_wide(), **{name: value})], id=f"subclass_{name}")
            for name, value in [
                ("child", _SubChild(q=1)),
                ("f", _FloatSub(1.0)),
                ("s", _StrSub("x")),
                ("i", True),
                ("ints", (1, 2)),
                ("mapping", {1: 2.0}),
            ]
        ),
        pytest.param([_assigned(_wide(), f=numpy.float64(1.5))], id="numpy_float"),
        *(
            pytest.param([_Loose(anything=value)], id=f"any_{index}")
            for index, value in enumerate([datetime(2026, 1, 1), {1: 2}, b"bytes", _Color.RED, {"deep": _Plain()}, 2**64])
        ),
        # pydantic writes a None key as "None"; it reaches a str-keyed dict through `Any` or an in-place mutation.
        pytest.param([_Loose(anything={None: 1})], id="none_key_any"),
        pytest.param([_Loose(anything=[{None: [1]}])], id="none_key_nested_any"),
        pytest.param([_assigned(_Text(s=""), keys={"a": 1, None: 2})], id="none_key_mutated"),
    ],
)
def test_declined(records):
    assert_declined(records)


@pytest.mark.parametrize("mode", ["null", "constants", "strings"])
def test_inf_nan_follows_config(mode):
    class Floats(GatewayStruct):
        model_config = ConfigDict(ser_json_inf_nan=mode)
        f: float
        fs: list[float]
        anything: Any = None

    assert_native([Floats(f=math.nan, fs=[math.inf, -math.inf, -0.0], anything={"x": math.nan})])


def test_unset_fields():
    class Partial(GatewayStruct):
        a: int
        b: str = "declared"
        c: int | None = None

    records = [
        Partial(),
        Partial(a=1, c=None),
        Partial.from_field_values(),
        Partial.from_field_values(b="x"),
        Partial.from_field_values(timestamp=None),
    ]
    assert_native(records)
    assert (
        Partial._dump_json_list(records[:1])
        == b'[{"id":"' + records[0].id.encode() + b'","timestamp":"' + records[0].timestamp.isoformat().encode() + b'","b":"declared","c":null}]'
    )


class _NameOf:
    """A fields-set entry of another type that hashes, and compares, like a field name."""

    def __init__(self, name):
        self.name = name

    def __hash__(self):
        return hash(self.name)

    def __eq__(self, other):
        return other == self.name


def test_unset_fields_by_fields_set_contents():
    class Partial(GatewayStruct):
        alpha: int
        beta: str
        gamma: int | None = None

    def with_set(*names):
        record = Partial.from_field_values(alpha=1, beta="x", gamma=2)
        record.__pydantic_fields_set__.clear()
        record.__pydantic_fields_set__.update(("id", "timestamp", *names))
        for name in {"alpha", "beta"} - {getattr(name, "name", name) for name in names}:
            record.__dict__[name] = None
        return record

    # Entries that are not field names, a removed entry, a name that is an equal but distinct str, and one
    # that is not a str at all.
    removed = with_set("alpha", "beta", "gone")
    removed.__pydantic_fields_set__.discard("gone")
    records = [
        with_set("alpha", *(f"junk{i}" for i in range(100))),
        removed,
        with_set("_beta"[1:]),
        with_set(_NameOf("alpha")),
        with_set(),
    ]
    assert_native(records)

    # More maybe-unset fields than the encoder tracks in one pass over the set.
    Many = create_model("Many", __base__=GatewayStruct, **{f"f{i}": (int, ...) for i in range(70)})
    assert_native([Many.from_field_values(**{f"f{i}": i for i in range(0, 70, 3)}), Many.from_field_values(**{f"f{i}": i for i in range(70)})])


def test_unset_field_holding_a_value_is_declined():
    record = _Ints()
    record.__dict__["i"] = 3
    assert_declined([record])


def test_reordered_fields_are_declined():
    class Pair(GatewayStruct):
        a: int = 1
        b: int = 2

    record = Pair()
    del record.__dict__["a"]
    record.__dict__["a"] = 1
    assert_declined([record])
    # A key after the fields is skipped, by pydantic too.
    record = Pair()
    record.__dict__["c"] = 3
    assert_native([record])


class _Kid(GatewayStruct):
    v: int = Field(default=1, serialization_alias="kid_v")


class _AliasedKid(GatewayStruct):
    model_config = ConfigDict(serialize_by_alias=True)
    v: int = Field(default=1, serialization_alias="kid_v")


@pytest.mark.parametrize("by_alias", [False, True])
@pytest.mark.parametrize("kid", [_Kid, _AliasedKid])
def test_aliases_follow_each_models_config(by_alias, kid):
    class Parent(GatewayStruct):
        model_config = ConfigDict(serialize_by_alias=by_alias)
        id: str = Field(default=None, alias="record_id")
        timestamp: datetime | None = Field(default=None, serialization_alias="event_time")
        child: kid
        v: int = Field(default=1, serialization_alias="parent_v")

    records = [Parent(child=kid(v=2)), Parent.from_field_values(), Parent.from_field_values(child=kid.from_field_values())]
    assert_native(records)


class _SharedKey(GatewayStruct):
    model_config = ConfigDict(serialize_by_alias=True)
    a: int = Field(default=None, serialization_alias="b")
    b: int = 3


class _ExtraAllowed(GatewayStruct):
    model_config = ConfigDict(extra="allow")
    a: int


class _Epoch(GatewayStruct):
    model_config = ConfigDict(ser_json_temporal="seconds")
    dt: datetime


class _IsoDelta(GatewayStruct):
    model_config = ConfigDict(ser_json_timedelta="iso8601")
    td: timedelta


class _Computed(GatewayStruct):
    a: int = 1

    @computed_field
    @property
    def doubled(self) -> int:
        return 2 * self.a


class _Node(GatewayStruct):
    label: str = ""
    parent: "_Node" = None


# A plain model's enums are written by value, a struct's by name.
class _FloatHolder(BaseModel):
    e: _FloatEnum


class _FloatValued(GatewayStruct):
    held: _FloatHolder


_Pair = Enum("_Pair", {"P": (1, 2)})


class _TupleHolder(BaseModel):
    e: _Pair


class _TupleValued(GatewayStruct):
    held: _TupleHolder


_Interval = Enum("_Interval", {"SHORT": timedelta(seconds=90)})


class _Leg(BaseModel):
    interval: _Interval = None


class _Timed(GatewayStruct):
    leg: _Leg = None


class _OwnUnset(GatewayStruct):
    a: int

    def _implicitly_unset(self):
        return set()


class _HasOwnUnset(GatewayStruct):
    child: _OwnUnset = None


class _UpperKeys(GatewayStruct):
    counts: dict[Annotated[str, PlainSerializer(str.upper)], int] = {}


class _ExcludeIf(GatewayStruct):
    a: int = Field(default=0, exclude_if=lambda v: v == 0)


class _IntList(RootModel[list[int]]):
    pass


class _HasRoot(GatewayStruct):
    ints: _IntList = None


class _AliasDrift(GatewayStruct):
    v: int = Field(serialization_alias="w")


# Set after the core schema was built: `_drop_implicitly_unset` then pops "w", while pydantic writes "v".
_AliasDrift.model_config["serialize_by_alias"] = True


class _HasAliasDrift(GatewayStruct):
    child: _AliasDrift = None


@pytest.mark.parametrize(
    "records",
    [
        pytest.param([_SharedKey.from_field_values(a=1)], id="shared_key"),
        pytest.param([_ExtraAllowed(a=1, z=2)], id="extra_allow"),
        pytest.param([_Computed()], id="computed_field"),
        pytest.param([_Node(label="a", parent=_Node(label="b"))], id="self_referential"),
        pytest.param([_Epoch(dt=datetime(2026, 1, 1))], id="epoch_datetimes"),
        pytest.param([_IsoDelta(td=timedelta(seconds=3))], id="iso_timedeltas"),
        # A float member may be written differently by inference inside a nested struct, and a tuple is not a scalar.
        pytest.param([_FloatValued(held=_FloatHolder(e=_FloatEnum.HALF))], id="float_enum"),
        pytest.param([_TupleValued(held=_TupleHolder(e=_Pair.P))], id="tuple_enum"),
        # pydantic infers this member's value with the outermost config: inside the struct, a float timedelta, not ISO 8601.
        pytest.param([_Timed(leg=_Leg(interval=_Interval.SHORT))], id="temporal_enum"),
        pytest.param([_HasOwnUnset(child=_OwnUnset.from_field_values())], id="nested_overridden_implicitly_unset"),
        pytest.param([_UpperKeys(counts={"a": 1})], id="key_serializer"),
        pytest.param([_ExcludeIf(a=0), _ExcludeIf(a=1)], id="exclude_if"),
        pytest.param([_HasRoot(ints=_IntList([1, 2]))], id="root_model"),
        pytest.param([_HasAliasDrift(child=_AliasDrift.from_field_values())], id="alias_config_drift"),
    ],
)
def test_shapes_without_plan(records):
    assert _plan(type(records[0])) is None
    assert type(records[0])._dump_json_list(records) in (None, _reference(records))
    assert prepare_response(records, is_list_model=True).body == _reference(records)


@needs_encoder
def test_rows_left_to_pydantic_are_only_the_declined_ones():
    """Written straight into a state's rows, only the records the encoder declines (wherever they are in the batch,
    whatever they wrote first) are dumped by pydantic, and every row is that record's own JSON."""
    declined = [_assigned(_wide(), child=_Child(q=1), f=numpy.float64(1.5)), _assigned(_wide(), mapping={1: 2.0}), _assigned(_wide(), s="\ud800x")]
    records = [_wide(), declined[2], declined[0], _wide(i=3), declined[1], _wide()]
    snapshot = state._rows_native.RowStore().snapshot(numpy.arange(len(records), dtype=numpy.int64))
    assert encode.fill(_plan(_Wide), snapshot, [5, 4, 3, 2, 1, 0], records) == [1, 2, 4]
    assert snapshot.missing() == [1, 3, 4]
    with pytest.raises(IndexError):
        encode.fill(_plan(_Wide), snapshot, [0, 6], [_wide(), _wide()])
    # The lone surrogate is an error for pydantic too
    del records[1]
    assert _filled(records) == _reference(records)


def test_numpy_ints_are_declined():
    # The batched pydantic path writes this one where dumping the record on its own raises; declining keeps that as it was.
    assert_declined([_assigned(_wide(), i=numpy.int64(3))], matches_reference=False)


def test_pandas_timestamps_are_declined():
    pd = pytest.importorskip("pandas")
    assert_declined([_Stamped(timestamp=pd.Timestamp("2020-01-01 00:00:00.123456789"))])
    assert_declined([_Stamped(timestamp=pd.NaT)])


def test_keys_of_another_type_warn_as_pydantic_does():
    class Counts(GatewayStruct):
        counts: dict[int, int] = {}

    records = [Counts.model_construct(counts={"1": 2})]
    expected = _reference(records)
    with pytest.warns(UserWarning, match="serializer warnings"):
        assert Counts._dump_json_list(records) == expected


def test_deep_and_cyclic_any_values_are_declined():
    deep = []
    for _ in range(100):
        deep = [deep]
    assert_declined([_Loose(anything=deep)])
    cyclic = []
    cyclic.append(cyclic)
    assert_declined([_Loose(anything=cyclic)])


@needs_encoder
def test_declined_chunks_fall_back_alone(monkeypatch):
    monkeypatch.setattr(base, "_DUMP_CHUNK", 7)
    fallback = []
    to_json = base._BoundSerializer.to_json
    monkeypatch.setattr(
        base._BoundSerializer, "to_json", lambda self, records, exclude: fallback.append(len(records)) or to_json(self, records, exclude)
    )
    records = [_Stamped(a=i) for i in range(20)]
    records[9].timestamp = datetime(2026, 7, 1, tzinfo=ZoneInfo("America/New_York"))
    assert _Stamped._dump_json_list(records) == _reference(records)
    assert fallback == [7]


def test_declined_chunk_with_dump_override():
    class Overridden(_Stamped):
        @classmethod
        def _dump_json_list(cls, records):
            return super()._dump_json_list(records)

    records = [Overridden(a=1), Overridden(a=2, timestamp=datetime(2026, 7, 1, tzinfo=ZoneInfo("America/New_York")))]
    assert Overridden._dump_json_list(records) == _reference(records)


@needs_encoder
def test_native_calls_are_bounded_by_chunk(monkeypatch):
    calls = []

    class Counting:
        def __getattr__(self, name):
            return getattr(encode, name)

        def dump(self, plan, records):
            calls.append(len(records))
            return encode.dump(plan, records)

    _Stamped._native_plan()  # Planned, and self-checked, before counting.
    monkeypatch.setattr(base, "_DUMP_CHUNK", 7)
    monkeypatch.setattr(base, "_encode_native", Counting())
    records = [_Stamped(a=i) for i in range(20)]
    assert _Stamped._dump_json_list(records) == _reference(records)
    assert calls == [7, 7, 6]


def test_switched_off_encoder_is_not_used(monkeypatch):
    class Fresh(GatewayStruct):
        a: int = 1

    monkeypatch.setattr(base, "_encode_native", None)
    monkeypatch.setattr(base, "_build_plan", lambda *args: pytest.fail("planned while switched off"))
    records = [Fresh()]
    assert Fresh._dump_json_list(records) == _reference(records)


@needs_encoder
def test_plan_is_rebuilt_with_the_schema():
    class Rebuilt(GatewayStruct):
        a: int = 1

    first = Rebuilt._native_plan()
    assert first is not None and Rebuilt._native_plan() is first
    Rebuilt.model_rebuild(force=True)
    assert Rebuilt._native_plan() is not first
    assert_native([Rebuilt()])


# A seeded corpus of struct shapes and values, each compared with pydantic.

_ENUMS = [_Color, _Level, _Side, _CspSide, _ColorByName]
_ZONES = [
    None,
    UTC,
    timezone(timedelta(hours=9)),
    timezone(-timedelta(hours=4, minutes=30)),
    timezone(timedelta(seconds=59)),
    ZoneInfo("Asia/Kolkata"),
]


def _random_float(rng):
    roll = rng.random()
    if roll < 0.3:
        return struct.unpack("<d", rng.randbytes(8))[0]
    if roll < 0.5:
        return rng.choice([0.0, -0.0, math.nan, math.inf, -math.inf, 5e-324, 1e16, 1e-7, 0.1, 1e22])
    return rng.uniform(-1, 1) * 10.0 ** rng.randint(-30, 30)


def _random_str(rng):
    alphabet = ["a", "Z", " ", '"', "\\", "/", "\n", "\x00", "\x1f", "\x7f", "é", " ", "日", "😀"]
    if rng.random() < 0.02:
        alphabet.append("\ud800")
    return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 8)))


def _random_datetime(rng):
    value = datetime(rng.randint(1, 9999), rng.randint(1, 12), rng.randint(1, 28), rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
    if rng.random() < 0.5:
        value = value.replace(microsecond=rng.randint(0, 999999))
    return value.replace(tzinfo=rng.choice(_ZONES))


class _Shapes:
    """Random annotations, each with a way to draw a value of it."""

    def __init__(self, rng):
        self.rng = rng
        self.count = 0

    def leaf(self):
        rng = self.rng
        return rng.choice(
            [
                (int, lambda: rng.choice([rng.randint(-1000, 1000), rng.randint(-(2**63), 2**63 - 1), 2**63, -(2**70)])),
                (float, lambda: _random_float(rng)),
                (str, lambda: _random_str(rng)),
                (bool, lambda: rng.random() < 0.5),
                (datetime, lambda: _random_datetime(rng)),
                (date, lambda: date(rng.randint(1, 9999), rng.randint(1, 12), rng.randint(1, 28))),
                (time, lambda: time(rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59), rng.choice([0, rng.randint(0, 999999)]))),
                (timedelta, lambda: timedelta(microseconds=rng.randint(-(10**18), 10**18))),
                *[(enum, lambda enum=enum: rng.choice(list(getattr(enum, "__origin__", enum)))) for enum in _ENUMS],
                (Any, lambda: rng.choice([None, 1, -0.5, "s", [1, None], {"k": math.inf}])),
            ]
        )

    def shape(self, depth=0):
        rng = self.rng
        roll = rng.random()
        if depth < 2 and roll < 0.12:
            inner, draw = self.shape(depth + 1)
            return list[inner], lambda: [draw() for _ in range(rng.randint(0, 3))]
        if depth < 2 and roll < 0.22:
            inner, draw = self.shape(depth + 1)
            return dict[str, inner], lambda: {_random_str(rng).replace("\ud800", ""): draw() for _ in range(rng.randint(0, 3))}
        if depth < 2 and roll < 0.3:
            inner, draw = self.shape(depth + 1)
            return inner | None, lambda: None if rng.random() < 0.3 else draw()
        if depth < 1 and roll < 0.38:
            cls, make = self.struct(depth + 1)
            return cls, make
        return self.leaf()

    def struct(self, depth=0):
        rng = self.rng
        self.count += 1
        fields, draws = {}, {}
        for index in range(rng.randint(1, 8)):
            annotation, draw = self.shape(depth)
            name = f"f{index}"
            default = rng.choice(["implicit", "none", "alias"])
            if default == "implicit":
                fields[name] = (annotation, ...)
            elif default == "none":
                fields[name] = (annotation, None)
            else:
                fields[name] = (annotation, Field(default=None, serialization_alias=f"alias_{index}"))
            draws[name] = draw
        config = ConfigDict(serialize_by_alias=rng.random() < 0.3, ser_json_inf_nan=rng.choice(["null", "null", "constants", "strings"]))
        cls = create_model(f"Random{self.count}", __base__=GatewayStruct, **fields)
        cls.model_config.update(config)
        cls.model_rebuild(force=True)

        def make():
            values = {name: draw() for name, draw in draws.items() if rng.random() < 0.7}
            if rng.random() < 0.3:
                values["timestamp"] = rng.choice([None, _random_datetime(rng)])
            try:
                return cls.from_field_values(**values) if rng.random() < 0.5 else cls(**values)
            except Exception:  # noqa: BLE001
                # A drawn value pydantic itself rejects, such as a lone surrogate in a key.
                return cls.from_field_values()

        return cls, make


def test_random_corpus():
    rng = random.Random(20261204)
    shapes = _Shapes(rng)
    planned = handled = 0
    for _ in range(150):
        cls, make = shapes.struct()
        records = [make() for _ in range(rng.randint(1, 12))]
        plan = _plan(cls)
        assert _outcome(cls._dump_json_list, records) == _outcome(_reference, records), records
        if plan is None:
            continue
        planned += 1
        for record in records:
            body = encode.dump(plan, [record])
            if body is not None:
                handled += 1
                assert b"[" + body + b"]" == _reference([record]), record
    # Most shapes, and most of their records, take the native path; the rest prove they decline.
    if encode is not None:
        assert planned > 100
        assert handled > 400
