"""The REST API, websocket, Kafka encoding and snapshots for channels of each record type."""

import dataclasses
from datetime import datetime
from typing import Annotated

import csp
import msgspec
import pytest
from csp import ts
from fastapi.testclient import TestClient
from pydantic import BaseModel, TypeAdapter

from csp_gateway import (
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    GatewayStruct,
    MountRestRoutes,
    MountWebSocketRoutes,
    State,
)
from csp_gateway.server.shared.json_converter import _convert_orjson_compatible
from csp_gateway.utils.struct.base import json_type, type_adapter_for, type_adapter_of


@dataclasses.dataclass
class _DataLeg:
    symbol: str = ""


@dataclasses.dataclass
class _DataOrder:
    id: str = ""
    quantity: int = 0
    legs: list[_DataLeg] = dataclasses.field(default_factory=list)


class _CspOrder(csp.Struct):
    id: str
    quantity: int
    tags: [str]


class _SpecLeg(msgspec.Struct):
    symbol: str = ""


class _SpecOrder(msgspec.Struct):
    id: str = ""
    quantity: int = 0
    legs: list[_SpecLeg] = []
    when: datetime | None = None


class _ModelOrder(BaseModel):
    id: str = ""
    quantity: int = 0


class _Tree(msgspec.Struct):
    name: str = ""
    children: list["_Tree"] = []


class _Plain:
    pass


class _Channels(GatewayChannels):
    data_orders: Annotated[ts[_DataOrder], State(keyby="id")] = None
    csp_orders: Annotated[ts[_CspOrder], State(keyby="id")] = None
    spec_orders: Annotated[ts[_SpecOrder], State(keyby="id")] = None
    model_orders: Annotated[ts[_ModelOrder], State(keyby="id")] = None
    spec_list: ts[list[_SpecOrder]] = None
    data_basket: dict[str, ts[_DataOrder]] = None

    def dynamic_keys(self):
        return {_Channels.data_basket: ["a", "b"]}


_SENT = ("data_orders", "csp_orders", "spec_orders", "model_orders", "spec_list")


class _Sends(GatewayModule):
    def connect(self, channels):
        for channel in _SENT:
            channels.add_send_channel(channel)
        channels.add_send_channel(_Channels.data_basket, "a")
        channels.add_send_channel(_Channels.data_basket, "b")


@pytest.fixture(scope="class")
def client(free_port):
    gateway = Gateway(
        modules=[_Sends(), MountRestRoutes(force_mount_all=True), MountWebSocketRoutes()],
        channels=_Channels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    yield TestClient(gateway.web_app.get_fastapi())
    gateway.stop()


class TestRest:
    @pytest.mark.parametrize("channel", ["data_orders", "csp_orders", "spec_orders", "model_orders"])
    def test_send_last_next_and_state(self, client, channel):
        sent = client.post(f"/api/v1/send/{channel}", json={"id": "a", "quantity": 5})
        assert sent.status_code == 200, sent.text
        assert (sent.json()[0]["id"], sent.json()[0]["quantity"]) == ("a", 5)
        for route in ("last", "state"):
            got = client.get(f"/api/v1/{route}/{channel}")
            assert got.status_code == 200, got.text
            assert [(row["id"], row["quantity"]) for row in got.json()] == [("a", 5)]

    @pytest.mark.parametrize("channel", ["data_orders", "csp_orders", "spec_orders", "model_orders"])
    def test_a_body_of_another_shape_is_refused(self, client, channel):
        refused = client.post(f"/api/v1/send/{channel}", json={"id": "a", "quantity": "many"})
        assert refused.status_code == 422, refused.text

    def test_nested_records_and_lists(self, client):
        when = "2026-11-23T09:30:00"
        body = [{"id": "a", "legs": [{"symbol": "S"}], "when": when}, {"id": "b"}]
        sent = client.post("/api/v1/send/spec_list", json=body)
        assert sent.status_code == 200, sent.text
        last = client.get("/api/v1/last/spec_list").json()
        assert [(row["id"], row["legs"], row["when"]) for row in last] == [("a", [{"symbol": "S"}], when), ("b", [], None)]
        sent = client.post("/api/v1/send/data_orders", json={"id": "n", "legs": [{"symbol": "T"}]})
        assert sent.json()[0]["legs"] == [{"symbol": "T"}]

    def test_a_dict_basket(self, client):
        assert client.post("/api/v1/send/data_basket/a", json={"id": "x", "quantity": 1}).status_code == 200
        assert client.get("/api/v1/last/data_basket/a").json() == [{"id": "x", "quantity": 1, "legs": []}]

    def test_openapi_describes_each_type(self, client):
        schema = client.get("/openapi.json").json()
        text = str(schema)
        for name in ("_DataOrder", "_ModelOrder"):
            assert name in schema["components"]["schemas"], name
        assert "'tags'" in str(schema["paths"]["/api/v1/send/csp_orders"]["post"]["requestBody"])
        # A msgspec type's schema is its own, written out where it is used.
        body = schema["paths"]["/api/v1/send/spec_orders"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        assert "'quantity': {'type': 'integer'" in str(body) and "'symbol'" in str(body)
        assert "$defs" not in text

    def test_websocket_send(self, client):
        with client.websocket_connect("/api/v1/stream") as websocket:
            websocket.send_json({"action": "subscribe", "channel": "spec_orders"}, mode="text")
            websocket.send_json({"action": "send", "channel": "spec_orders", "data": {"id": "ws", "quantity": 9}}, mode="text")
            message = websocket.receive_json()
            assert message["channel"] == "spec_orders"
            assert [(row["id"], row["quantity"]) for row in message["data"]] == [("ws", 9)]


class TestAdapters:
    def test_json_type(self):
        assert json_type(_DataOrder) is _DataOrder and json_type(_ModelOrder) is _ModelOrder and json_type(int) is int
        assert json_type(_SpecOrder) is json_type(_SpecOrder) is not _SpecOrder
        adapter = TypeAdapter(json_type(_SpecOrder))
        order = adapter.validate_python({"id": "a", "legs": [{"symbol": "S"}]})
        assert order == _SpecOrder("a", legs=[_SpecLeg("S")]) and adapter.validate_python(order) is order
        assert adapter.dump_json(order) == b'{"id":"a","quantity":0,"legs":[{"symbol":"S"}],"when":null}'
        with pytest.raises(ValueError, match="Expected `int`, got `str`"):
            adapter.validate_python({"quantity": "many"})

    def test_the_schema_of_a_type_that_holds_itself(self):
        schema = TypeAdapter(json_type(_Tree)).json_schema()
        assert schema["properties"]["children"]["items"] == {"type": "object"}
        assert "$defs" not in schema and "$ref" not in str(schema)

    @pytest.mark.parametrize(
        ("record", "json"),
        [
            (_DataOrder("a", 1, [_DataLeg("S")]), b'{"id":"a","quantity":1,"legs":[{"symbol":"S"}]}'),
            (_CspOrder(id="a", tags=["x"]), b'{"id":"a","tags":["x"]}'),
            (_SpecOrder("a"), b'{"id":"a","quantity":0,"legs":[],"when":null}'),
            (_ModelOrder(id="a"), b'{"id":"a","quantity":0}'),
        ],
    )
    def test_type_adapter_for(self, record, json):
        adapter = type_adapter_for(record)
        assert adapter is type_adapter_of(type(record))
        assert adapter.dump_json(record) == json
        assert adapter.validate_json(json) == record

    @pytest.mark.parametrize("value", ["text", 1, {"a": 1}, _Plain()])
    def test_other_types_have_no_adapter(self, value):
        with pytest.raises(AttributeError, match="has no attribute 'type_adapter'"):
            type_adapter_for(value)

    def test_a_type_with_a_pydantic_schema_of_its_own(self):
        from pydantic_core import core_schema

        class Money:
            def __init__(self, amount):
                self.amount = amount

            @classmethod
            def __get_pydantic_core_schema__(cls, source, handler):
                return core_schema.no_info_plain_validator_function(
                    lambda value: value if isinstance(value, cls) else cls(value),
                    serialization=core_schema.plain_serializer_function_ser_schema(lambda money: money.amount),
                )

        assert type_adapter_for(Money(5)).dump_json(Money(5)) == b"5"
        assert type_adapter_of(Money).validate_python(7).amount == 7


class TestEncoding:
    def test_records_as_json_ready_data(self):
        when = datetime(2026, 11, 23, 9, 30)
        assert _convert_orjson_compatible(_DataOrder("a", 1, [_DataLeg("S")])) == {"id": "a", "quantity": 1, "legs": [{"symbol": "S"}]}
        # A field a csp.Struct leaves unset is left out.
        assert _convert_orjson_compatible(_CspOrder(id="a", tags=["x"])) == {"id": "a", "tags": ["x"]}
        assert _convert_orjson_compatible(_SpecOrder("a", when=when)) == {"id": "a", "quantity": 0, "legs": [], "when": when}
        assert _convert_orjson_compatible([_Plain]) == [_Plain]

    def test_kafka_reads_each_type(self):
        from csp_gateway import ReadWriteKafka

        read = ReadWriteKafka.deserialize_to_target
        module = type("Module", (), {"subscribe_with_struct_id": True, "subscribe_with_struct_timestamp": True})()
        assert read(module, {"id": "a", "quantity": 2}, _DataOrder) == _DataOrder("a", 2)
        assert read(module, {"id": "a", "quantity": 2}, _CspOrder) == _CspOrder(id="a", quantity=2)
        assert read(module, [{"id": "a"}, {"id": "b"}], list[_SpecOrder]) == [_SpecOrder("a"), _SpecOrder("b")]
        assert read(module, {"id": "a"}, _ModelOrder) == _ModelOrder(id="a")

    def test_snapshots_record_each_type(self):
        fields = _Channels._snapshot_model.model_fields
        assert {"data_orders", "csp_orders", "spec_orders", "model_orders", "spec_list", "data_basket"} <= fields.keys()
        snapshot = _Channels._snapshot_model.model_validate(
            {
                "data_orders": {"id": "a", "legs": [{"symbol": "S"}]},
                "csp_orders": {"id": "b", "tags": ["x"]},
                "spec_orders": {"id": "c"},
                "spec_list": [{"id": "d"}],
                "data_basket": {"a": {"id": "e"}},
            }
        )
        assert snapshot.data_orders == _DataOrder("a", legs=[_DataLeg("S")])
        assert snapshot.csp_orders == _CspOrder(id="b", tags=["x"])
        assert (snapshot.spec_orders, snapshot.spec_list) == (_SpecOrder("c"), [_SpecOrder("d")])
        assert snapshot.data_basket == {"a": _DataOrder("e")}

    def test_a_channel_of_another_type_is_not_recorded(self):
        with pytest.warns(UserWarning, match="will not be available via web APIs: .*_Plain"):

            class Other(GatewayChannels):
                plain: ts[_Plain] = None
                models: ts[GatewayStruct] = None

        assert "plain" not in Other._snapshot_model.model_fields and "models" in Other._snapshot_model.model_fields


def test_duckdb_state_of_a_plain_pydantic_model():
    state = State[_ModelOrder](keyby="id")
    state.insert(_ModelOrder(id="a", quantity=1))
    state.insert(_ModelOrder(id="b", quantity=2))
    assert state.query() == [_ModelOrder(id="a", quantity=1), _ModelOrder(id="b", quantity=2)]


class TestClientStructs:
    @pytest.mark.parametrize(
        ("cls", "item", "expected"),
        [
            (_DataOrder, {"id": "a", "legs": [{"symbol": "S"}]}, _DataOrder("a", legs=[_DataLeg("S")])),
            (_SpecOrder, {"id": "a", "legs": [{"symbol": "S"}]}, _SpecOrder("a", legs=[_SpecLeg("S")])),
            (_CspOrder, {"id": "a", "tags": ["x"]}, _CspOrder(id="a", tags=["x"])),
            (_ModelOrder, {"id": "a"}, _ModelOrder(id="a")),
        ],
    )
    def test_a_response_as_records_of_each_type(self, cls, item, expected):
        from csp_gateway.client.client import ResponseWrapper
        from csp_gateway.server.web.routes.shared import get_fully_qualified_type_name

        type_name = get_fully_qualified_type_name(list[json_type(cls)])
        assert type_name == f"{__name__}.{cls.__name__}"
        assert ResponseWrapper(json_data=[item], type_name=type_name).as_struct() == [expected]
        assert ResponseWrapper(json_data=item, type_name=type_name).as_struct() == expected
