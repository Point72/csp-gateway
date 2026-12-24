"""The REST API, websocket, Kafka encoding and snapshots for channels of each record type."""

import dataclasses
import time
from datetime import datetime, timedelta
from enum import Enum
from typing import Annotated

import csp
import meteorjson
import msgspec
import pytest
from csp import ts
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from csp_gateway import (
    Filter,
    FilterCondition,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    GatewayStruct,
    MountRestRoutes,
    MountWebSocketRoutes,
    Query,
    Stage,
    State,
    StateType,
)
from csp_gateway.server.shared.json_converter import _convert_orjson_compatible
from csp_gateway.utils.struct.base import has_type_adapter, json_type, type_adapter_for, type_adapter_of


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


class _Side(Enum):
    BUY = 1
    SELL = 2


@dataclasses.dataclass
class _DataSided:
    id: str = ""
    side: _Side = _Side.BUY


class _CspSided(csp.Struct):
    id: str
    side: _Side


class _SpecSided(msgspec.Struct, rename="camel"):
    id: str = ""
    side: _Side = _Side.BUY
    fill_count: int = 0
    held_for: timedelta = timedelta(0)
    by_level: dict[int, str] = {}
    venues: set[str] = set()


@dataclasses.dataclass
class _Dangling:
    other: "NotDefinedAnywhere" = None  # noqa: F821


class _Aliased(BaseModel):
    model_config = ConfigDict(serialize_by_alias=True)

    key: str = Field("", serialization_alias="theKey")
    quantity: int = 0


class _Channels(GatewayChannels):
    data_orders: Annotated[ts[_DataOrder], State(keyby="id")] = None
    csp_orders: Annotated[ts[_CspOrder], State(keyby="id")] = None
    spec_orders: Annotated[ts[_SpecOrder], State(keyby="id")] = None
    model_orders: Annotated[ts[_ModelOrder], State(keyby="id")] = None
    spec_list: ts[list[_SpecOrder]] = None
    data_basket: dict[str, ts[_DataOrder]] = None
    spec_basket: dict[str, ts[_SpecSided]] = None
    spec_list_basket: dict[str, ts[list[_SpecSided]]] = None

    def dynamic_keys(self):
        return {_Channels.data_basket: ["a", "b"], _Channels.spec_basket: ["a"], _Channels.spec_list_basket: ["a"]}


_SENT = ("data_orders", "csp_orders", "spec_orders", "model_orders", "spec_list")


class _Sends(GatewayModule):
    def connect(self, channels):
        for channel in _SENT:
            channels.add_send_channel(channel)
        channels.add_send_channel(_Channels.data_basket, "a")
        channels.add_send_channel(_Channels.data_basket, "b")
        channels.add_send_channel(_Channels.spec_basket, "a")
        channels.add_send_channel(_Channels.spec_list_basket, "a")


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

    def test_a_dict_basket_of_msgspec_records(self, client):
        sent = client.post("/api/v1/send/spec_basket/a", json={"id": "x", "side": 2, "fillCount": 3, "byLevel": {"1": "top"}, "venues": ["N"]})
        assert sent.status_code == 200, sent.text
        expected = {"id": "x", "side": 2, "fillCount": 3, "heldFor": "P0D", "byLevel": {"1": "top"}, "venues": ["N"]}
        assert client.get("/api/v1/last/spec_basket/a").json() == [expected]
        assert client.post("/api/v1/send/spec_list_basket/a", json=[{"id": "y"}]).status_code == 200
        assert [row["id"] for row in client.get("/api/v1/last/spec_list_basket/a").json()] == ["y"]

    def test_next(self, client):
        import threading

        got = []
        waiting = threading.Thread(target=lambda: got.append(client.get("/api/v1/next/data_orders")))
        waiting.start()
        deadline = time.monotonic() + 10
        while waiting.is_alive() and time.monotonic() < deadline:
            client.post("/api/v1/send/data_orders", json={"id": "next", "quantity": 1})
            waiting.join(timeout=0.2)
        assert got and got[0].status_code == 200 and got[0].json()[0]["id"] == "next"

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
        # A default that is not JSON, as a set is, is written as JSON.
        basket = schema["paths"]["/api/v1/send/spec_basket/{key}"]["post"]["requestBody"]["content"]["application/json"]["schema"]
        assert "'venues': {'type': 'array'" in str(basket) and "'default': []" in str(basket)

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

    @pytest.mark.parametrize(
        "records",
        [
            [_DataOrder("a", 1, [_DataLeg("S")]), _DataOrder("b")],
            [_CspOrder(id="a", tags=["x"]), _CspOrder(id="b")],
            [_SpecOrder("a"), _SpecOrder("b", when=datetime(2026, 11, 23, 9, 30))],
            [_ModelOrder(id="a"), _ModelOrder(id="b", quantity=2)],
            [_Aliased(key="a", quantity=1), _Aliased(key="b")],
            [_SpecSided("a", _Side.SELL, 7), _SpecSided("b")],
        ],
    )
    def test_a_list_of_records_is_written_as_each_is(self, records):
        from csp_gateway.server.web.routes.shared import _dump_records

        each = b"[" + b",".join(type_adapter_for(record).dump_json(record) for record in records) + b"]"
        assert _dump_records(records) == each
        assert _dump_records(records[:1]) == b"[" + type_adapter_for(records[0]).dump_json(records[0]) + b"]"

    def test_a_type_with_its_own_adapter_is_written_by_it(self):
        from csp_gateway.server.web.routes.shared import _dump_records

        class Own(BaseModel):
            a: int = 1

            @classmethod
            def type_adapter(cls):
                return type("Adapter", (), {"dump_json": staticmethod(lambda record: b'"own"')})()

        assert _dump_records([Own(), Own()]) == b'["own","own"]'

    def test_records_of_one_type_are_written_in_one_call(self, monkeypatch):
        from csp_gateway.server.web.routes import shared

        calls = []
        monkeypatch.setattr(shared, "type_adapter_for", lambda record: calls.append(record) or type_adapter_for(record))
        records = [_DataOrder("a"), _DataOrder("b"), _DataOrder("c")]
        assert shared._dump_records(records) == b"[" + b",".join(type_adapter_for(record).dump_json(record) for record in records) + b"]"
        # Asked once, for the record that says whether these are records at all.
        assert len(calls) == 1

    def test_records_of_several_types_are_written_one_at_a_time(self):
        from csp_gateway.server.web.routes.shared import _dump_records

        class Wider(_ModelOrder):
            extra: int = 5

        assert _dump_records([_ModelOrder(id="a"), Wider(id="b")]) == b'[{"id":"a","quantity":0},{"id":"b","quantity":0,"extra":5}]'

    @pytest.mark.parametrize("value", ["text", 1, {"a": 1}, _Plain(), [_DataOrder()]])
    def test_other_types_have_no_adapter(self, value):
        assert not has_type_adapter(type(value))
        with pytest.raises(AttributeError, match="has no attribute 'type_adapter'"):
            type_adapter_for(value)

    def test_has_type_adapter(self):
        for cls in (_DataOrder, _CspOrder, _SpecOrder, _ModelOrder, GatewayStruct, _Dangling):
            assert has_type_adapter(cls), cls
        for cls in (list[_DataOrder], _DataOrder | None, "text", None):
            assert not has_type_adapter(cls), cls

    def test_the_schema_of_a_tagged_union(self):
        class Cat(msgspec.Struct, tag=True):
            lives: int = 9

        class Dog(msgspec.Struct, tag=True):
            name: str = ""

        class Owner(msgspec.Struct):
            pet: Cat | Dog

        schema = TypeAdapter(json_type(Owner)).json_schema()
        assert "$defs" not in str(schema) and "mapping" not in str(schema)
        assert meteorjson.loads(meteorjson.dumps(schema)) == schema
        assert TypeAdapter(json_type(Owner)).validate_python({"pet": {"type": "Dog", "name": "Rex"}}) == Owner(Dog("Rex"))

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
        # A field a csp.Struct leaves unset is left out.
        assert _convert_orjson_compatible(_CspOrder(id="a", tags=["x"])) == {"id": "a", "tags": ["x"]}
        when = datetime(2026, 11, 23, 9, 30)
        assert _convert_orjson_compatible(_SpecOrder("a", when=when)) == {"id": "a", "quantity": 0, "legs": [], "when": "2026-11-23T09:30:00"}
        assert _convert_orjson_compatible([_Plain, 1.5, None]) == [_Plain, 1.5, None]
        # A dataclass is left for the JSON library to write, wherever it is held.
        order = _DataOrder("a", 1, [_DataLeg("S")])
        assert _convert_orjson_compatible(order) is order and _convert_orjson_compatible({"held": [order]}) == {"held": [order]}

    def test_a_csp_struct_that_holds_what_pydantic_cannot_write(self):
        import numpy as np

        class Sized(csp.Struct):
            id: str
            sizes: np.ndarray
            other: object

        written = _convert_orjson_compatible(Sized(id="a", sizes=np.array([1.0, 2.0])))
        assert meteorjson.loads(meteorjson.dumps(written, option=meteorjson.OPT_SERIALIZE_NUMPY)) == {"id": "a", "sizes": [1.0, 2.0]}

    def test_type_adapter_for_asks_the_record_first(self):
        class Own:
            def type_adapter(self):
                return "mine"

        assert type_adapter_for(Own()) == "mine"

    def test_kafka_reads_each_type(self):
        from csp_gateway import ReadWriteKafka

        read = ReadWriteKafka.deserialize_to_target
        module = type("Module", (), {"subscribe_with_struct_id": True, "subscribe_with_struct_timestamp": True})()
        assert read(module, {"id": "a", "quantity": 2}, _DataOrder) == _DataOrder("a", 2)
        assert read(module, {"id": "a", "quantity": 2}, _CspOrder) == _CspOrder(id="a", quantity=2)
        assert read(module, [{"id": "a"}, {"id": "b"}], list[_SpecOrder]) == [_SpecOrder("a"), _SpecOrder("b")]
        assert read(module, {"id": "a"}, _ModelOrder) == _ModelOrder(id="a")

    @pytest.mark.parametrize(
        "record",
        [
            _DataSided("a", _Side.SELL),
            _CspSided(id="a", side=_Side.SELL),
            _SpecSided("a", _Side.SELL, 7, timedelta(seconds=90), {1: "x"}),
            [_SpecSided("a"), _SpecSided("b", _Side.SELL)],
        ],
    )
    def test_kafka_reads_back_what_it_writes(self, record):
        from csp_gateway import ReadWriteKafka

        module = type("Module", (), {"subscribe_with_struct_id": True, "subscribe_with_struct_timestamp": True})()
        module.serialize_to_python = lambda value: ReadWriteKafka.serialize_to_python(module, value)
        written = meteorjson.loads(ReadWriteKafka.serialize(module, record))
        typ = list[type(record[0])] if isinstance(record, list) else type(record)
        assert ReadWriteKafka.deserialize_to_target(module, written, typ) == record

    def test_snapshots_record_gateway_structs_only(self):
        class Recorded(GatewayChannels):
            structs: ts[GatewayStruct] = None
            data: ts[_DataOrder] = None
            specs: ts[list[_SpecOrder]] = None
            models: ts[_ModelOrder] = None
            dangling: ts[_Dangling] = None

        assert Recorded._snapshot_model.model_fields.keys() == {"structs", "csp_engine_timestamp"}

    def test_metadata_that_is_no_marker_is_left_alone(self):
        import numpy as np

        channels = type("Good", (GatewayChannels,), {"__annotations__": {"channel": Annotated[ts[_ModelOrder], np.array([1, 2])]}, "channel": None})
        assert channels.markers("channel", State) == []

    @pytest.mark.parametrize("marker", [State, Stage])
    def test_a_marker_has_to_be_made(self, marker):
        with pytest.raises(TypeError, match=f"Bad.channel is annotated with the class {marker.__name__}"):
            type("Bad", (GatewayChannels,), {"__annotations__": {"channel": Annotated[ts[_ModelOrder], marker]}, "channel": None})

    def test_a_channel_of_another_type_is_not_recorded(self):
        with pytest.warns(UserWarning, match="will not be available via web APIs: .*_Plain") as warned:

            class Other(GatewayChannels):
                plain: ts[_Plain] = None
                models: ts[GatewayStruct] = None
                data: ts[_DataOrder] = None

        assert len(warned) == 1
        assert "plain" not in Other._snapshot_model.model_fields and "models" in Other._snapshot_model.model_fields


def test_duckdb_state_of_a_plain_pydantic_model():
    state = State[_ModelOrder](keyby="id")
    assert state.state_type() == StateType.DUCKDB
    state.insert(_ModelOrder(id="a", quantity=1))
    state.insert(_ModelOrder(id="b", quantity=2))
    assert state.query() == [_ModelOrder(id="a", quantity=1), _ModelOrder(id="b", quantity=2)]
    query = Query(filters=[Filter(attr="quantity", by=FilterCondition(value=2, where="=="))])
    assert state.query(query) == [_ModelOrder(id="b", quantity=2)]


def test_duckdb_state_keeps_the_records_it_loads_with_one_it_stores_as_text():
    class Big(BaseModel):
        id: str = ""
        n: int = 0

    state = State[Big](keyby="id")
    for i in range(3):
        state.insert(Big(id=str(i), n=i))
    state.insert(Big(id="big", n=2**64))
    assert sorted(record.id for record in state.query()) == ["0", "1", "2", "big"]


def test_duckdb_state_of_a_model_that_serializes_by_alias():
    state = State[_Aliased](keyby="key")
    assert state.state_type() == StateType.DUCKDB
    for key, quantity in (("a", 1), ("b", 2), ("a", 3)):
        state.insert(_Aliased(key=key, quantity=quantity))
    assert sorted((record.key, record.quantity) for record in state.query()) == [("a", 3), ("b", 2)]
    query = Query(filters=[Filter(attr="quantity", by=FilterCondition(value=2, where="=="))])
    assert [record.key for record in state.query(query)] == ["b"]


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

    def test_text_keys_of_a_msgspec_record(self):
        from csp_gateway.client.client import ResponseWrapper

        item = {"id": "a", "byLevel": {"1": "top"}}
        assert ResponseWrapper(json_data=item, type_name=f"{__name__}._SpecSided").as_struct() == _SpecSided("a", by_level={1: "top"})
