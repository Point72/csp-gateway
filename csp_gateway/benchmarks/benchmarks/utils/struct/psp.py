"""Encoding structs for Perspective, by the shape of the struct, the size of the batch and what reads the columns."""

from datetime import datetime
from enum import Enum

import pyarrow
from perspective import Server
from pydantic import field_serializer, model_serializer

from csp_gateway import GatewayStruct
from csp_gateway.utils.struct import psp
from csp_gateway.utils.struct.psp import PspField

_BATCH_SIZES = [1, 10, 100, 5_000]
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


class RawOverride(Flat):
    params: dict

    @classmethod
    def psp_field_overrides(cls, excluded_columns=None):
        return {"params": PspField(_PARAMS_TYPE, convert=dict, raw=True)}


class DumpedOverride(Flat):
    params: dict

    @classmethod
    def psp_field_overrides(cls, excluded_columns=None):
        return {"params": PspField(_PARAMS_TYPE)}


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


#: Struct type and what makes its i-th record, by name.
_SHAPES = {
    "flat": (Flat, lambda i: _flat(Flat, i)),
    # Records that leave fields unset, which every cell is then checked for.
    "sparse": (Flat, lambda i: Flat(oms_id=f"O-{i}", quantity=100.0 + i, timestamp=_NOW)),
    "nested": (Nested, lambda i: _flat(Nested, i, security=Security(symbol="AAPL", exchange="XNAS", timestamp=_NOW))),
    "dict": (WithDict, lambda i: _flat(WithDict, i, params=_PARAMS)),
    "raw_override": (RawOverride, lambda i: _flat(RawOverride, i, params=_PARAMS)),
    "dumped_override": (DumpedOverride, lambda i: _flat(DumpedOverride, i, params=_PARAMS)),
    "serialized": (Serialized, lambda i: _flat(Serialized, i)),
    "json_serialized": (JsonSerialized, lambda i: _flat(JsonSerialized, i)),
    "model_serialized": (ModelSerialized, lambda i: _flat(ModelSerialized, i)),
}


class _Reader:
    """Selects what reads the columns for the encoders a benchmark makes."""

    def select(self, reader):
        self._native = getattr(psp, "_psp_native", None)
        if reader == "native" and self._native is None:
            raise NotImplementedError("the csp_gateway.csp_gateway extension is not built")
        if reader == "pyarrow":
            psp._psp_native = None

    def teardown(self, *_):
        psp._psp_native = self._native


class EncodeIpc(_Reader):
    """A batch of structs to the Arrow IPC stream a Perspective table is updated with."""

    params = [list(_SHAPES), _BATCH_SIZES, _READERS]
    param_names = ["Shape", "#Records", "Reader"]

    def setup(self, shape, size, reader):
        self.select(reader)
        cls, make = _SHAPES[shape]
        self.encoder = cls.psp_arrow_encoder()
        self.records = [make(i) for i in range(size)]

    def time_encode_ipc(self, shape, size, reader):
        self.encoder.encode_ipc(self.records)


class MakeEncoder:
    """What a table costs at startup: reading the struct type, and checking it against its `psp_schema`."""

    params = [list(_SHAPES)]
    param_names = ["Shape"]

    def setup(self, shape):
        self.cls = _SHAPES[shape][0]

    def time_psp_arrow_encoder(self, shape):
        self.cls.psp_arrow_encoder()


class TableUpdate(_Reader):
    """Encoding next to the Perspective update it feeds, which sets how much encoding can matter."""

    params = [_BATCH_SIZES, _READERS]
    param_names = ["#Records", "Reader"]

    def setup(self, size, reader):
        self.select(reader)
        self.encoder = Nested.psp_arrow_encoder()
        self.records = [_SHAPES["nested"][1](i) for i in range(size)]
        self.payload = self.encoder.encode_ipc(self.records)
        self.table = Server().new_local_client().table(self.encoder.empty_ipc(), index="oms_id")

    def time_update(self, size, reader):
        self.table.update(self.payload)

    def time_encode_and_update(self, size, reader):
        self.table.update(self.encoder.encode_ipc(self.records))
