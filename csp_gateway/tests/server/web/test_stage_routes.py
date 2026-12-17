from queue import Queue

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient
from pydantic import BaseModel, PrivateAttr

from csp_gateway import (
    Channels,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    GatewayStruct,
    MountRestRoutes,
)


class StageOrder(GatewayStruct):
    symbol: str = ""
    quantity: int = 0
    price: float = 0.0


class StageChannels(GatewayChannels):
    orders: ts[StageOrder] = None


class StageGateway(Gateway):
    channels_model: type[Channels] = StageChannels  # type: ignore[assignment]


class StageModule(GatewayModule):
    def connect(self, channels: StageChannels) -> None:
        channels.set_channel(StageChannels.orders, csp.null_ts(StageOrder))
        channels.set_stage(StageChannels.orders)

    def shutdown(self) -> None:
        pass


class PlainOrder(BaseModel):
    id: object | None = None
    symbol: str = ""


class UnkeyedOrder(BaseModel):
    symbol: str = ""


class PlainStageChannels(GatewayChannels):
    orders: ts[PlainOrder] = None
    unkeyed: ts[UnkeyedOrder] = None
    gateway_orders: ts[StageOrder] = None


@csp.node
def _collect_orders(orders: ts[PlainOrder], received: Queue) -> None:
    if csp.ticked(orders):
        received.put(orders)


class PlainStageModule(GatewayModule):
    _received: Queue = PrivateAttr(default_factory=Queue)

    def connect(self, channels: PlainStageChannels) -> None:
        channels.set_channel(PlainStageChannels.orders, csp.null_ts(PlainOrder))
        channels.set_stage(PlainStageChannels.orders)
        channels.add_send_channel(PlainStageChannels.orders)
        _collect_orders(channels.get_channel(PlainStageChannels.orders), self._received)
        channels.set_channel(PlainStageChannels.unkeyed, csp.null_ts(UnkeyedOrder))
        channels.set_stage(PlainStageChannels.unkeyed)
        channels.add_send_channel(PlainStageChannels.unkeyed)
        channels.set_channel(PlainStageChannels.gateway_orders, csp.null_ts(StageOrder))
        channels.set_stage(PlainStageChannels.gateway_orders)

    def shutdown(self) -> None:
        pass


@pytest.fixture
def received_orders():
    return Queue()


@pytest.fixture
def plain_stage_client(free_port, received_orders):
    module = PlainStageModule()
    module._received = received_orders
    gateway = StageGateway(
        channels_model=PlainStageChannels,
        modules=[module, MountRestRoutes(force_mount_all=True)],
        channels=PlainStageChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi())
    finally:
        gateway.stop()


@pytest.mark.parametrize(
    "channel,payload",
    [
        ("unkeyed", {"symbol": "AAPL"}),
        ("orders", {"id": None, "symbol": "AAPL"}),
        ("orders", {"id": [], "symbol": "AAPL"}),
        ("gateway_orders", {"id": None, "symbol": "AAPL"}),
    ],
)
def test_invalid_identity_returns_400_without_storing_items(plain_stage_client, channel, payload):
    client = plain_stage_client
    route = f"/api/v1/stage/{channel}"
    for attempt in range(2):
        response = client.post(route, json=payload)
        assert response.status_code == 400
        assert client.get(route).json() == []
        assert client.put(route).json() == {}

    staging_id = next(iter(client.post(route).json()))
    response = client.post(f"{route}?id={staging_id}", json=payload)
    assert response.status_code == 400
    response = client.request("DELETE", f"{route}?id={staging_id}", json=payload)
    assert response.status_code == 400
    assert client.put(route).json() == {staging_id: []}


def test_plain_model_stage_routes_full_lifecycle(plain_stage_client, received_orders):
    client = plain_stage_client
    first = {"id": "order-1", "symbol": "AAPL"}
    second = {"id": "order-2", "symbol": "MSFT"}
    response = client.post("/api/v1/send/orders", json=first)
    assert response.status_code == 200
    assert response.json() == [first]
    assert received_orders.get(timeout=5).model_dump() == first

    response = client.post("/api/v1/stage/orders", json=first)
    assert response.status_code == 200
    staging_id = next(iter(response.json()))
    assert response.json() == {staging_id: [first]}

    response = client.post("/api/v1/stage/orders", json=second)
    assert response.status_code == 200
    assert client.put("/api/v1/stage/orders").json() == {staging_id: [first, second]}

    response = client.request("DELETE", "/api/v1/stage/orders", json=first)
    assert response.status_code == 200
    assert response.json() == {staging_id: [second]}

    response = client.patch("/api/v1/stage/orders")
    assert response.status_code == 200
    assert response.json() == {staging_id: [second]}
    assert received_orders.get(timeout=5).model_dump() == second
    assert client.get("/api/v1/stage/orders").json() == []


def test_plain_model_without_identity_can_still_be_sent(plain_stage_client):
    payload = {"symbol": "AAPL"}
    response = plain_stage_client.post("/api/v1/send/unkeyed", json=payload)
    assert response.status_code == 200
    assert response.json() == [payload]


def test_stage_routes_basic_flow(free_port):
    gateway = StageGateway(
        modules=[
            StageModule(),
            MountRestRoutes(force_mount_all=True),
        ],
        channels=StageChannels(),
        settings=GatewaySettings(PORT=free_port),
    )

    gateway.start(rest=True, _in_test=True)
    client = TestClient(gateway.web_app.get_fastapi())
    try:
        # List staged channels
        response = client.get("/api/v1/stage/")
        assert response.status_code == 200
        assert "orders" in response.json()

        # stage_add: create new staging with an item
        payload = {"symbol": "AAPL", "quantity": 10, "price": 190.5}
        response = client.post("/api/v1/stage/orders", json=payload)
        assert response.status_code == 200
        add_result = response.json()
        assert len(add_result) == 1
        staging_id = next(iter(add_result.keys()))
        assert add_result[staging_id][0]["symbol"] == "AAPL"

        # stage_list: ensure staging is present
        response = client.get("/api/v1/stage/orders")
        assert response.status_code == 200
        assert staging_id in response.json()

        # stage_lookup specific staging
        response = client.put(f"/api/v1/stage/orders?id={staging_id}")
        assert response.status_code == 200
        lookup_result = response.json()
        assert staging_id in lookup_result
        assert lookup_result[staging_id][0]["quantity"] == 10

        # stage_release specific staging
        response = client.patch(f"/api/v1/stage/orders?id={staging_id}")
        assert response.status_code == 200
        release_result = response.json()
        assert staging_id in release_result
        assert release_result[staging_id][0]["symbol"] == "AAPL"

        # stage_list after release should no longer include released ID
        response = client.get("/api/v1/stage/orders")
        assert response.status_code == 200
        assert staging_id not in response.json()
    finally:
        gateway.stop()


def test_stage_routes_full_lifecycle(free_port):
    """Test the full stage lifecycle: new, add, remove, lookup, list, release."""
    gateway = StageGateway(
        modules=[
            StageModule(),
            MountRestRoutes(force_mount_all=True),
        ],
        channels=StageChannels(),
        settings=GatewaySettings(PORT=free_port),
    )

    gateway.start(rest=True, _in_test=True)
    client = TestClient(gateway.web_app.get_fastapi())
    try:
        # stage_new: POST with no body creates empty staging
        response = client.post("/api/v1/stage/orders")
        assert response.status_code == 200
        result = response.json()
        assert len(result) == 1
        staging_id = next(iter(result.keys()))
        assert result[staging_id] == []

        # stage_add: POST with body adds to latest staging
        payload = {"symbol": "AAPL", "quantity": 10, "price": 190.5}
        response = client.post(f"/api/v1/stage/orders?id={staging_id}", json=payload)
        assert response.status_code == 200
        result = response.json()
        assert result[staging_id][0]["symbol"] == "AAPL"

        # stage_add: add second item
        payload2 = {"symbol": "MSFT", "quantity": 5, "price": 400.0}
        response = client.post(f"/api/v1/stage/orders?id={staging_id}", json=payload2)
        assert response.status_code == 200
        result = response.json()
        assert len(result[staging_id]) == 2

        # stage_list
        response = client.get("/api/v1/stage/orders")
        assert response.status_code == 200
        assert staging_id in response.json()

        # stage_lookup
        response = client.put(f"/api/v1/stage/orders?id={staging_id}")
        assert response.status_code == 200
        lookup = response.json()
        assert len(lookup[staging_id]) == 2

        # stage_remove: DELETE with body removes specific struct
        item_to_remove = lookup[staging_id][0]
        response = client.request("DELETE", f"/api/v1/stage/orders?id={staging_id}", json=item_to_remove)
        assert response.status_code == 200
        result = response.json()
        assert len(result[staging_id]) == 1
        assert result[staging_id][0]["symbol"] == "MSFT"

        # stage_release
        response = client.patch(f"/api/v1/stage/orders?id={staging_id}")
        assert response.status_code == 200
        release_result = response.json()
        assert staging_id in release_result
        assert release_result[staging_id][0]["symbol"] == "MSFT"

        # After release, staging gone
        response = client.get("/api/v1/stage/orders")
        assert response.status_code == 200
        assert staging_id not in response.json()
    finally:
        gateway.stop()


def test_reject_drops_a_staging_without_releasing_it(plain_stage_client, received_orders):
    (staging_id,) = plain_stage_client.post("/api/v1/stage/orders", json={"id": "o1", "symbol": "AAPL"}).json()
    response = plain_stage_client.post(f"/api/v1/stage/orders/reject?id={staging_id}")
    assert response.status_code == 200
    assert [record["symbol"] for record in response.json()[staging_id]] == ["AAPL"]
    assert plain_stage_client.get("/api/v1/stage/orders").json() == []
    # The channel sees only what is released afterwards
    plain_stage_client.post("/api/v1/stage/orders", json={"id": "o2", "symbol": "GOOG"})
    assert plain_stage_client.patch("/api/v1/stage/orders").status_code == 200
    assert received_orders.get(timeout=5).symbol == "GOOG"


def test_reject_without_ids_rejects_every_staging_on_the_hyphenated_route(plain_stage_client):
    plain_stage_client.post("/api/v1/stage/gateway-orders", json={"symbol": "AAPL"})
    plain_stage_client.post("/api/v1/stage/gateway-orders")
    response = plain_stage_client.post("/api/v1/stage/gateway-orders/reject")
    assert response.status_code == 200
    assert sorted(len(records) for records in response.json().values()) == [0, 1]
    assert plain_stage_client.get("/api/v1/stage/gateway_orders").json() == []


class AreaPerItemModule(GatewayModule):
    def connect(self, channels: StageChannels) -> None:
        channels.set_channel(StageChannels.orders, csp.null_ts(StageOrder))
        channels.set_stage(StageChannels.orders, area_per_item=True)

    def shutdown(self) -> None:
        pass


def test_stage_post_with_id_is_400_when_area_per_item(free_port):
    gateway = StageGateway(
        modules=[AreaPerItemModule(), MountRestRoutes(force_mount_all=True)],
        channels=StageChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    client = TestClient(gateway.web_app.get_fastapi())
    try:
        first = client.post("/api/v1/stage/orders", json={"symbol": "AAPL"})
        second = client.post("/api/v1/stage/orders", json={"symbol": "MSFT"})
        assert first.status_code == second.status_code == 200
        assert first.json().keys() != second.json().keys()
        sid = next(iter(first.json()))
        response = client.post(f"/api/v1/stage/orders?id={sid}", json={"symbol": "IBM"})
        assert response.status_code == 400
        assert "its own area" in response.json()["detail"]
    finally:
        gateway.stop()


class WaveChannels(GatewayChannels):
    waves: ts[list[StageOrder]] = None
    singles: ts[list[StageOrder]] = None


@csp.node
def _collect_waves(waves: ts[list[StageOrder]], received: Queue) -> None:
    if csp.ticked(waves):
        received.put(waves)


class WaveModule(GatewayModule):
    _received: Queue = PrivateAttr(default_factory=Queue)

    def connect(self, channels: WaveChannels) -> None:
        channels.set_channel(WaveChannels.waves, csp.null_ts(list[StageOrder]))
        channels.set_stage(WaveChannels.waves)
        _collect_waves(channels.get_channel(WaveChannels.waves), self._received)
        channels.set_channel(WaveChannels.singles, csp.null_ts(list[StageOrder]))
        channels.set_stage(WaveChannels.singles, area_per_item=True)

    def shutdown(self) -> None:
        pass


@pytest.fixture
def wave_client(free_port):
    module = WaveModule()
    gateway = StageGateway(
        channels_model=WaveChannels,
        modules=[module, MountRestRoutes(force_mount_all=True)],
        channels=WaveChannels(),
        settings=GatewaySettings(PORT=free_port),
    )
    gateway.start(rest=True, _in_test=True)
    try:
        yield TestClient(gateway.web_app.get_fastapi()), module._received
    finally:
        gateway.stop()


def _symbols(records):
    return [r["symbol"] for r in records]


def test_a_wave_is_staged_in_one_area_and_released_as_one_tick(wave_client):
    client, received = wave_client
    response = client.post("/api/v1/stage/waves", json=[{"symbol": "AAPL"}, {"symbol": "MSFT"}])
    assert response.status_code == 200
    ((sid, records),) = response.json().items()
    assert _symbols(records) == ["AAPL", "MSFT"]

    # A later wave joins the named area.
    response = client.post(f"/api/v1/stage/waves?id={sid}", json=[{"symbol": "IBM"}])
    assert _symbols(response.json()[sid]) == ["AAPL", "MSFT", "IBM"]

    assert client.patch(f"/api/v1/stage/waves?id={sid}").status_code == 200
    assert [o.symbol for o in received.get(timeout=5)] == ["AAPL", "MSFT", "IBM"]
    assert client.get("/api/v1/stage/waves").json() == []


def test_removing_a_wave_removes_each_of_its_records(wave_client):
    client, _ = wave_client
    ((sid, records),) = client.post("/api/v1/stage/waves", json=[{"symbol": "AAPL"}, {"symbol": "MSFT"}, {"symbol": "IBM"}]).json().items()

    response = client.request("DELETE", f"/api/v1/stage/waves?id={sid}", json=[{"id": records[0]["id"]}, {"id": records[2]["id"]}])
    assert response.status_code == 200
    assert _symbols(response.json()[sid]) == ["MSFT"]


def test_a_wave_with_an_invalid_record_stages_none_of_it(wave_client):
    client, _ = wave_client
    response = client.post("/api/v1/stage/waves", json=[{"symbol": "AAPL"}, {"id": None, "symbol": "MSFT"}])
    assert response.status_code == 400
    assert client.put("/api/v1/stage/waves").json() == {}


def test_a_wave_on_an_area_per_item_channel_stages_each_record_alone(wave_client):
    client, _ = wave_client
    response = client.post("/api/v1/stage/singles", json=[{"symbol": "AAPL"}, {"symbol": "MSFT"}])
    assert response.status_code == 200
    assert sorted(_symbols(records) for records in response.json().values()) == [["AAPL"], ["MSFT"]]
