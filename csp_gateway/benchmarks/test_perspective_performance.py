"""Encoding structs for Perspective, by the shape of the struct, the size of the batch and what reads the columns."""

import dataclasses
from datetime import datetime
from enum import Enum

import csp
import msgspec
import pyarrow
import pytest
from perspective import Server
from pydantic import field_serializer, model_serializer

from csp_gateway import Column, GatewayStruct, PerspectiveTransforms
from csp_gateway.server.modules.web.perspective import _encoder_for
from csp_gateway.utils.struct import psp

_BATCH_SIZES = [10, pytest.param(5_000, marks=pytest.mark.slow)]
#: "native" reads plain columns with `_psp_native`, where it is built; "pyarrow" builds every column with pyarrow.
_READERS = ["native", "pyarrow"]
_NOW = datetime(2026, 11, 16, 12, 0, 0)
_PARAMS = {"limit": 1.5, "venue": "XNAS", "clip": 500}
_PARAMS_TYPE = pyarrow.struct([("limit", pyarrow.float64()), ("venue", pyarrow.string()), ("clip", pyarrow.int64())])


class Side(Enum):
    BUY = 1
    SELL = 2


class Security(GatewayStruct):
    symbol: str
    exchange: str


class Flat(GatewayStruct):
    oms_id: str
    account: str
    side: Side
    quantity: float
    price: float
    filled: float
    leaves: int
    live: bool


class Nested(Flat):
    security: Security


class WithDict(Flat):
    params: dict


class Position(GatewayStruct):
    symbol: str
    quantity: float
    price: float


class Aggregate(GatewayStruct):
    account: str
    total: float
    positions: list[Position]
    tags: list[str]


@dataclasses.dataclass
class DataFlat:
    oms_id: str
    account: str
    side: Side
    quantity: float
    price: float
    filled: float
    leaves: int
    live: bool
    timestamp: datetime


class CspFlat(csp.Struct):
    oms_id: str
    account: str
    side: Side
    quantity: float
    price: float
    filled: float
    leaves: int
    live: bool
    timestamp: datetime


class SpecFlat(msgspec.Struct):
    oms_id: str
    account: str
    side: Side
    quantity: float
    price: float
    filled: float
    leaves: int
    live: bool
    timestamp: datetime


@dataclasses.dataclass
class DataPosition:
    symbol: str
    quantity: float
    price: float


@dataclasses.dataclass
class DataAggregate:
    account: str
    total: float
    positions: list[DataPosition]
    tags: list[str]


class MixedAggregate(GatewayStruct):
    """A model that holds dataclasses, each read by the reader of its own type."""

    account: str
    total: float
    positions: list[DataPosition]
    tags: list[str]


class Book:
    """The data of an `Aggregate` in a class of no base, which only a transform can show."""

    def __init__(self, account, total, positions, tags):
        self.account = account
        self.total = total
        self.positions = positions
        self.tags = tags


def _symbols(record):
    return "|".join(position.symbol for position in record.positions)


def _tags(record):
    return "|".join(record.tags)


_BOOK_SCHEMA = pyarrow.schema(
    [("account", pyarrow.string()), ("total", pyarrow.float64()), ("positions", pyarrow.string()), ("tags", pyarrow.string())]
)


def _book_table(books):
    columns = [[book.account for book in books], [book.total for book in books], list(map(_symbols, books)), list(map(_tags, books))]
    return pyarrow.Table.from_arrays([pyarrow.array(column, type=field.type) for column, field in zip(columns, _BOOK_SCHEMA)], schema=_BOOK_SCHEMA)


#: Transforms, by the shape that is encoded with them.
_TRANSFORMS = {
    "typed_dict": PerspectiveTransforms.columns(params=_PARAMS_TYPE),
    "summarized_lists": PerspectiveTransforms.columns(positions=Column(str, _symbols), tags=Column(str, _tags)),
    "stringified_lists": PerspectiveTransforms.stringify_lists(separator="|", front="", end=""),
    "plain_class": PerspectiveTransforms.columns(account=str, total=float, positions=Column(str, _symbols), tags=Column(str, _tags)),
    "plain_class_batch": PerspectiveTransforms.batch(_BOOK_SCHEMA, _book_table),
}


class Serialized(Flat):
    @field_serializer("price")
    def _round_price(self, value):
        return None if value is None else round(value, 2)


class JsonSerialized(Flat):
    @field_serializer("price", when_used="json")
    def _round_price(self, value):
        return None if value is None else round(value, 2)


class ModelSerialized(Flat):
    """Read through `model_dump` whole: a serializer on the model can change any column."""

    @model_serializer(mode="wrap")
    def _as_is(self, handler):
        return handler(self)


def _flat(cls, i, **more):
    return cls(
        oms_id=f"O-{i}",
        account="ACC1",
        side=Side.BUY if i % 2 else Side.SELL,
        quantity=100.0 + i,
        price=25.5,
        filled=0.0,
        leaves=100,
        live=True,
        timestamp=_NOW,
        **more,
    )


def _positions(i):
    return [Position(symbol=f"S{j}", quantity=1.0 + i, price=2.0, timestamp=_NOW) for j in range(10)]


def _aggregate(i):
    return Aggregate(account=f"A{i}", total=float(i), positions=_positions(i), tags=["a", "b", "c"], timestamp=_NOW)


def _other_flat(cls):
    """What makes the i-th record of a record type with the fields of `Flat`."""
    return lambda i: cls(
        oms_id=f"O-{i}",
        account="ACC1",
        side=Side.BUY if i % 2 else Side.SELL,
        quantity=100.0 + i,
        price=25.5,
        filled=0.0,
        leaves=100,
        live=True,
        timestamp=_NOW,
    )


def _data_aggregate(i):
    return DataAggregate(f"A{i}", float(i), [DataPosition(f"S{j}", 1.0 + i, 2.0) for j in range(10)], ["a", "b", "c"])


def _mixed_aggregate(i):
    positions = [DataPosition(f"S{j}", 1.0 + i, 2.0) for j in range(10)]
    return MixedAggregate(account=f"A{i}", total=float(i), positions=positions, tags=["a", "b", "c"], timestamp=_NOW)


def _book(i):
    return Book(f"A{i}", float(i), _positions(i), ["a", "b", "c"])


#: Record type and what makes its i-th record, by name. A shape named in `_TRANSFORMS` is encoded with that transform.
_SHAPES = {
    "flat": (Flat, lambda i: _flat(Flat, i)),
    # Records that leave fields unset, which every cell is then checked for.
    "sparse": (Flat, lambda i: Flat(oms_id=f"O-{i}", quantity=100.0 + i, timestamp=_NOW)),
    "nested": (Nested, lambda i: _flat(Nested, i, security=Security(symbol="AAPL", exchange="XNAS", timestamp=_NOW))),
    "dict": (WithDict, lambda i: _flat(WithDict, i, params=_PARAMS)),
    "typed_dict": (WithDict, lambda i: _flat(WithDict, i, params=_PARAMS)),
    # A list of ten structs and a list of text: as nested Arrow lists, as one text column each, and with only the text joined.
    "nested_lists": (Aggregate, _aggregate),
    "summarized_lists": (Aggregate, _aggregate),
    "stringified_lists": (Aggregate, _aggregate),
    # The fields of `flat` and of `nested_lists` in record types that are not pydantic models.
    "flat_dataclass": (DataFlat, _other_flat(DataFlat)),
    "flat_csp_struct": (CspFlat, _other_flat(CspFlat)),
    "flat_msgspec": (SpecFlat, _other_flat(SpecFlat)),
    "nested_lists_dataclass": (DataAggregate, _data_aggregate),
    "nested_lists_model_of_dataclasses": (MixedAggregate, _mixed_aggregate),
    "plain_class": (Book, _book),
    "plain_class_batch": (Book, _book),
    "serialized": (Serialized, lambda i: _flat(Serialized, i)),
    "json_serialized": (JsonSerialized, lambda i: _flat(JsonSerialized, i)),
    "model_serialized": (ModelSerialized, lambda i: _flat(ModelSerialized, i)),
}


def _encoder(shape):
    return _encoder_for(_SHAPES[shape][0], None, _TRANSFORMS.get(shape))


@pytest.fixture(params=_READERS)
def reader(request, monkeypatch):
    """Selects what reads the columns for the encoders a benchmark makes."""
    if request.param == "native" and psp._psp_native is None:
        pytest.skip("the csp_gateway.csp_gateway extension is not built")
    if request.param == "pyarrow":
        monkeypatch.setattr(psp, "_psp_native", None)
    return request.param


@pytest.mark.parametrize("size", _BATCH_SIZES)
@pytest.mark.parametrize("shape", list(_SHAPES))
def test_encode_ipc(benchmark, shape, size, reader):
    """A batch of records to the Arrow IPC stream a Perspective table is updated with."""
    encoder = _encoder(shape)
    records = [_SHAPES[shape][1](i) for i in range(size)]
    benchmark(encoder.encode_ipc, records)


@pytest.mark.parametrize("shape", list(_SHAPES))
def test_make_encoder(benchmark, shape):
    """What a table costs at startup: reading the record type, and any transform's columns."""
    benchmark(_encoder, shape)


#: The index of the table a shape updates, for the shapes whose update is timed.
_INDEXES = {"nested": "oms_id", "nested_lists": None, "summarized_lists": "account", "plain_class": "account"}


@pytest.fixture
def update(request, reader):
    """An encoder, a batch of its records, and the table they update."""
    shape, size = request.param
    encoder = _encoder(shape)
    records = [_SHAPES[shape][1](i) for i in range(size)]
    return encoder, records, Server().new_local_client().table(encoder.empty_ipc(), index=_INDEXES[shape], list_flatten="cartesian")


_UPDATES = [pytest.param((shape, 10), id=f"{shape}-10") for shape in _INDEXES] + [
    pytest.param((shape, 5_000), id=f"{shape}-5000", marks=pytest.mark.slow) for shape in _INDEXES
]


@pytest.mark.parametrize("update", _UPDATES, indirect=True)
def test_table_update(benchmark, update):
    """The Perspective update an encoded batch feeds, which sets how much encoding can matter.

    A list column makes a row per element, which is most of what an update of `nested_lists` costs.
    """
    encoder, records, table = update
    benchmark(table.update, encoder.encode_ipc(records))


@pytest.mark.parametrize("update", _UPDATES, indirect=True)
def test_encode_and_update(benchmark, update):
    encoder, records, table = update
    benchmark(lambda: table.update(encoder.encode_ipc(records)))


class FlatAggregate(GatewayStruct):
    account: str
    total: float
    positions: str
    tags: str


class CspAggregate(csp.Struct):
    account: str
    total: float
    positions: str
    tags: str


#: What an engine transform turns an `Aggregate` into on each tick, by name. "none" is the graph with no transform.
_ENGINE_TARGETS = {
    "none": None,
    "dict": lambda record: {"account": record.account, "total": record.total, "positions": _symbols(record), "tags": _tags(record)},
    "csp_struct": lambda record: CspAggregate(account=record.account, total=record.total, positions=_symbols(record), tags=_tags(record)),
    "gateway_struct": lambda record: FlatAggregate(
        account=record.account, total=record.total, positions=_symbols(record), tags=_tags(record), id=record.id, timestamp=_NOW
    ),
}
_ENGINE_TICKS = 2_000


@pytest.mark.parametrize("target", list(_ENGINE_TARGETS))
def test_engine_transform(benchmark, target):
    """What a transform node costs the engine thread: a graph of `_ENGINE_TICKS` ticks, with a node that builds each row type."""
    from datetime import timedelta

    from csp_gateway import EngineTransforms

    records = [_aggregate(i) for i in range(_ENGINE_TICKS)]
    make = _ENGINE_TARGETS[target]

    @csp.node
    def build(record: csp.ts[object]) -> csp.ts[object]:
        if csp.ticked(record):
            return make(record)

    @csp.node
    def sink(record: csp.ts[object]):
        if csp.ticked(record):
            pass

    @csp.graph
    def graph():
        edge = csp.curve(object, [(timedelta(microseconds=i + 1), record) for i, record in enumerate(records)])
        sink(edge if make is None else EngineTransforms.node(build).apply(edge))

    benchmark(lambda: csp.run(graph, starttime=_NOW, endtime=timedelta(seconds=1)))
