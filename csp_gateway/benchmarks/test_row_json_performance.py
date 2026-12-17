"""Writing and reading a channel's records as JSON, by the type of the record."""

import dataclasses
from datetime import datetime

import csp
import meteorjson
import msgspec
import pytest
from pydantic import BaseModel, TypeAdapter

from csp_gateway import GatewayStruct
from csp_gateway.server.web.routes.shared import _dump_records
from csp_gateway.utils.struct.base import json_type

_RECORDS = 1_000
_NOW = datetime(2026, 11, 16, 12, 0, 0)


class StructOrder(GatewayStruct):
    account: str
    quantity: float
    price: float
    live: bool
    tags: list[str]


class ModelOrder(BaseModel):
    account: str
    quantity: float
    price: float
    live: bool
    tags: list[str]


@dataclasses.dataclass
class DataOrder:
    account: str
    quantity: float
    price: float
    live: bool
    tags: list[str]


class CspOrder(csp.Struct):
    account: str
    quantity: float
    price: float
    live: bool
    tags: [str]


class SpecOrder(msgspec.Struct):
    account: str
    quantity: float
    price: float
    live: bool
    tags: list[str]


_TYPES = {"gateway_struct": StructOrder, "pydantic": ModelOrder, "dataclass": DataOrder, "csp_struct": CspOrder, "msgspec": SpecOrder}


def _records(cls):
    more = {"timestamp": _NOW} if cls is StructOrder else {}
    return [cls(account=f"A{i}", quantity=100.0 + i, price=25.5, live=True, tags=["a", "b"], **more) for i in range(_RECORDS)]


@pytest.mark.parametrize("record_type", list(_TYPES))
def test_dump_records(benchmark, record_type):
    """What a REST response or a websocket message of `_RECORDS` records costs to write."""
    records = _records(_TYPES[record_type])
    assert len(meteorjson.loads(benchmark(_dump_records, records))) == _RECORDS


@pytest.mark.parametrize("record_type", list(_TYPES))
def test_validate_records(benchmark, record_type):
    """What a request body of `_RECORDS` records costs to read."""
    cls = _TYPES[record_type]
    adapter = TypeAdapter(list[json_type(cls)])
    body = meteorjson.loads(_dump_records(_records(cls)))
    assert len(benchmark(adapter.validate_python, body)) == _RECORDS
