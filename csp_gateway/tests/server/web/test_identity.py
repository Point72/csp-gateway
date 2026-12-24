"""Lookup and staging for channels whose records are given an id by an `Identity` marker."""

import dataclasses
from datetime import datetime
from typing import Annotated

import msgspec
import pytest
from csp import ts
from fastapi.testclient import TestClient

from csp_gateway import (
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    GatewayStruct,
    Identity,
    MountRestRoutes,
    Stage,
)
from csp_gateway.utils.struct.base import global_lookup


@dataclasses.dataclass
class _Order:
    order_id: str = ""
    quantity: int = 0
    created: datetime | None = None


class _Fill(msgspec.Struct):
    ref: int = 0
    quantity: int = 0


class _Quote(GatewayStruct):
    bid: float = 0.0


@dataclasses.dataclass
class _Unresolved:
    id: str = ""
    other: "NotDefinedAnywhere" = None  # noqa: F821


class _Channels(GatewayChannels):
    orders: Annotated[ts[_Order], Identity(id="order_id", timestamp="created"), Stage()] = None
    fills: Annotated[ts[list[_Fill]], Identity(id="ref")] = None
    order_basket: Annotated[dict[str, ts[_Order]], Identity(id="order_id")] = None
    anonymous: ts[_Order] = None
    quotes: Annotated[ts[_Quote], Identity()] = None

    def dynamic_keys(self):
        return {_Channels.order_basket: ["a"]}


class _Sends(GatewayModule):
    def connect(self, channels):
        for channel in ("orders", "fills", "anonymous", "quotes"):
            channels.add_send_channel(channel)
        channels.add_send_channel(_Channels.order_basket, "a")


@pytest.fixture(scope="class")
def client(free_port):
    gateway = Gateway(modules=[_Sends(), MountRestRoutes(force_mount_all=True)], channels=_Channels(), settings=GatewaySettings(PORT=free_port))
    gateway.start(rest=True, _in_test=True)
    yield TestClient(gateway.web_app.get_fastapi())
    gateway.stop()


def _eventually(get, expected, tries=50):
    """A record is registered when it ticks, a moment after the send that carries it returns."""
    import time

    for _ in range(tries):
        response = get()
        if response.status_code == 200 and response.json() == expected:
            return response
        time.sleep(0.05)
    raise AssertionError((response.status_code, response.text))


class TestLookup:
    def test_a_record_is_looked_up_by_the_id_its_channel_declares(self, client):
        assert client.post("/api/v1/send/orders", json={"order_id": "ident-o-1", "quantity": 5}).status_code == 200
        expected = [{"order_id": "ident-o-1", "quantity": 5, "created": None}]
        _eventually(lambda: client.get("/api/v1/lookup/orders/ident-o-1"), expected)
        _eventually(lambda: client.get("/api/v1/lookup/id/ident-o-1"), expected)
        assert global_lookup("ident-o-1", _Order) == _Order("ident-o-1", 5)
        assert client.get("/api/v1/lookup/orders/missing").json() == []

    def test_records_of_a_list_and_of_a_dict_basket(self, client):
        assert client.post("/api/v1/send/fills", json=[{"ref": 7, "quantity": 1}, {"ref": 8}]).status_code == 200
        # An id that is not text is looked up by its text.
        _eventually(lambda: client.get("/api/v1/lookup/fills/8"), [{"ref": 8, "quantity": 0}])
        assert global_lookup("7", _Fill) == _Fill(7, 1)
        assert client.post("/api/v1/send/order_basket/a", json={"order_id": "b-1"}).status_code == 200
        _eventually(lambda: client.get("/api/v1/lookup/order_basket/b-1"), [{"order_id": "b-1", "quantity": 0, "created": None}])

    def test_a_channel_with_no_identity_has_no_lookup(self, client):
        assert client.post("/api/v1/send/anonymous", json={"order_id": "x-1"}).status_code == 200
        assert client.get("/api/v1/lookup/anonymous/x-1").status_code == 404
        assert "anonymous" not in client.get("/api/v1/lookup/").json()
        assert {"orders", "fills", "order_basket", "quotes"} <= set(client.get("/api/v1/lookup/").json())

    def test_a_gateway_struct_is_looked_up_as_before(self, client):
        sent = client.post("/api/v1/send/quotes", json={"bid": 1.5}).json()[0]
        assert client.get(f"/api/v1/lookup/quotes/{sent['id']}").json() == [sent]


class TestStaging:
    def test_items_are_staged_and_removed_by_the_declared_id(self, client):
        first = {"order_id": "s-1", "quantity": 1, "created": None}
        second = {"order_id": "s-2", "quantity": 2, "created": None}
        staged = client.post("/api/v1/stage/orders", json=first)
        assert staged.status_code == 200, staged.text
        staging_id = next(iter(staged.json()))
        assert staged.json() == {staging_id: [first]}
        assert client.post("/api/v1/stage/orders", json=second).status_code == 200
        assert client.put("/api/v1/stage/orders").json() == {staging_id: [first, second]}
        # Removed by its id alone, whatever else the body says of it.
        removed = client.request("DELETE", "/api/v1/stage/orders", json={"order_id": "s-1", "quantity": 99})
        assert removed.status_code == 200 and removed.json() == {staging_id: [second]}
        released = client.patch("/api/v1/stage/orders")
        assert released.status_code == 200 and released.json() == {staging_id: [second]}
        _eventually(lambda: client.get("/api/v1/last/orders"), [second])
        # A released record ticks on the channel, and so can be looked up.
        _eventually(lambda: client.get("/api/v1/lookup/orders/s-2"), [second])

    def test_an_item_without_the_declared_id_is_refused(self, client):
        refused = client.post("/api/v1/stage/orders", json={"quantity": 3, "order_id": None})
        assert refused.status_code in (400, 422), refused.text


class TestMarker:
    def test_renew(self):
        identity = Identity(id="order_id", timestamp="created")
        order = _Order("old", 1)
        identity.renew(order, id=True)
        assert order.order_id not in ("old", "") and order.created is None
        identity.renew(order, timestamp=True)
        assert isinstance(order.created, datetime) and order.created.tzinfo is None
        fill = _Fill(1)
        Identity(id="ref").renew(fill, id=True, timestamp=True)
        assert fill.ref != 1 and identity.id_of(_Order("x")) == "x" and identity.id_of(object()) is None

    def test_a_channel_takes_one_identity(self):
        with pytest.raises(ValueError, match="Twice.orders declares 2 Identity markers"):

            class Twice(GatewayChannels):
                orders: Annotated[ts[_Order], Identity(id="order_id"), Identity()] = None

    def test_identity_of(self):
        assert _Channels.identity_of("orders").id == "order_id" and _Channels.identity_of("anonymous") is None
        assert repr(_Channels.identity_of("fills")) == "Identity(id='ref', timestamp=None)"


class _Keyed(msgspec.Struct):
    key: int = 0
    text: str = ""


class _PanelChannels(GatewayChannels):
    orders: Annotated[ts[_Order], Identity(id="order_id")] = None
    keyed: Annotated[ts[_Keyed], Identity(id="key"), Stage()] = None


class _PanelModule(GatewayModule):
    def connect(self, channels):
        import csp

        channels.set_channel("orders", csp.null_ts(_Order))
        # Staged by a call, where `keyed` is staged by its annotation.
        channels.set_stage("orders")
        channels.add_send_channel("keyed")


class TestStagingPanel:
    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        from csp_gateway import MountStagingPanel

        return Gateway(
            modules=[_PanelModule(), MountRestRoutes(force_mount_all=True), MountStagingPanel()],
            channels=_PanelChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_the_panel_shows_and_removes_records_by_the_declared_id(self, gateway, client):
        from csp_gateway import MountStagingPanel

        panel = next(module for module in gateway.modules if isinstance(module, MountStagingPanel))
        assert client.post("/api/v1/stage/orders", json={"order_id": "p-1", "quantity": 4}).status_code == 200
        assert client.post("/api/v1/stage/keyed", json={"key": 7, "text": "hello"}).status_code == 200
        # Staged by `set_stage` and by the annotation alike, a channel's areas are keyed by its declared id.
        stages = gateway.channels._stages
        assert (stages["orders"].id_field, stages["orders"].keyed, stages["keyed"].id_field) == ("order_id", True, "key")
        areas = {area.channel: area for area in panel._snapshot().areas}
        (order,), (keyed,) = areas["orders"].records, areas["keyed"].records
        assert [column.id for column in areas["orders"].columns] == ["order_id", "quantity", "created"]
        # The whole record, which the route reads as one of the channel's type and matches by its id.
        assert (order.id, order.key) == ("p-1", {"order_id": "p-1", "quantity": 4, "created": None})
        assert (keyed.id, keyed.key, [cell.value for cell in keyed.cells]) == ("7", {"key": 7, "text": "hello"}, ["7", "hello"])
        for area, record in ((areas["orders"], order), (areas["keyed"], keyed)):
            removed = client.request("DELETE", "/api/v1" + area.url.split("/api/v1", 1)[-1], json=record.key)
            assert removed.status_code == 200, removed.text
        assert all(not area.records for area in panel._snapshot().areas)


def test_a_removal_body_keeps_a_large_id_exact():
    from csp_gateway import MountStagingPanel

    big = 2**60 + 7
    assert MountStagingPanel._removal_body(_Keyed(big, "x"), "key") == {"key": str(big), "text": "x"}
    assert MountStagingPanel._removal_body(_Keyed(7), "key") == {"key": 7, "text": ""}
    # A record with no JSON form is still removed by its id.
    assert MountStagingPanel._removal_body(type("Bare", (), {"id": "b"})(), "id") == {"id": "b"}


def test_a_record_with_a_required_field_is_removed_by_the_body_the_panel_sends():
    from csp_gateway import MountStagingPanel
    from csp_gateway.utils.struct.base import type_adapter_of

    @dataclasses.dataclass
    class Required:
        order_id: str
        quantity: int

    body = MountStagingPanel._removal_body(Required("r-1", 3), "order_id")
    assert type_adapter_of(Required).validate_python(body) == Required("r-1", 3)


class TestStageManager:
    def _manager(self, keyed=True):
        from csp_gateway.server.gateway.csp.stage import _StageManager

        events = []
        manager = _StageManager(on_event=events.extend)
        if keyed:
            manager.id_field, manager.keyed = "order_id", True
        return manager, events

    def test_an_item_takes_the_place_of_the_one_with_its_id(self):
        manager, events = self._manager()
        first, second, other = _Order("d", 1), _Order("d", 2), _Order("e", 3)
        (staging_id,) = manager.stage_add(first)
        manager.stage_add(other, [staging_id])
        manager.stage_add(second, [staging_id])
        assert manager.stage_lookup(staging_id)[staging_id] == [second, other]
        actions = [(str(action).rsplit(".", 1)[-1], items) for action, _, items, _ in events]
        assert actions == [("CREATED", []), ("ADDED", [first]), ("ADDED", [other]), ("REMOVED", [first]), ("ADDED", [second])]
        manager.stage_remove(_Order("d"), [staging_id])
        assert manager.stage_lookup(staging_id)[staging_id] == [other]
        assert [(str(action).rsplit(".", 1)[-1], items) for action, _, items, _ in events][-1] == ("REMOVED", [second])

    def test_an_item_needs_the_declared_id(self):
        manager, _ = self._manager()

        @dataclasses.dataclass
        class Unkeyed:
            order_id: str | None = None

        with pytest.raises(ValueError, match="Staged items must have a non-null order_id"):
            manager.stage_add(Unkeyed())

    def test_a_stage_with_no_identity_keeps_every_item(self):
        manager, events = self._manager(keyed=False)

        @dataclasses.dataclass
        class Plain:
            id: str
            x: int = 0

        first, second = Plain("a", 1), Plain("a", 2)
        (staging_id,) = manager.stage_add(first)
        manager.stage_add(second, [staging_id])
        assert manager.stage_lookup(staging_id)[staging_id] == [first, second]
        # Nothing is reported as removed while it is still staged.
        assert [str(action).rsplit(".", 1)[-1] for action, *_ in events] == ["CREATED", "ADDED"]

    def test_an_item_staged_into_every_area_takes_the_place_of_the_one_with_its_id(self):
        manager, _ = self._manager()
        (staging_id,) = manager.stage_add(_Order("a", 1))
        assert manager.stage_add(_Order("a", 2), []) == [staging_id]
        assert manager.stage_lookup(staging_id) == {staging_id: [_Order("a", 2)]}


class TestRegistry:
    def test_the_latest_record_of_a_type_is_found_by_its_id(self):
        from csp_gateway.utils.struct.base import register_lookup

        first, second = _Order("r-1", 1), _Order("r-1", 2)
        register_lookup(first, "r-1")
        register_lookup(second, "r-1")
        assert global_lookup("r-1", _Order) is second and global_lookup("r-1") is second

    def test_a_record_does_not_take_over_the_id_of_another_type(self):
        from csp_gateway.utils.struct.base import register_lookup

        quote = _Quote(bid=1.0)
        register_lookup(_Order(quote.id, 9), quote.id)
        assert global_lookup(quote.id) is quote
        assert global_lookup(quote.id, _Order) == _Order(quote.id, 9)
        # An id is its text, whatever it is.
        register_lookup(_Fill(41), 41)
        assert global_lookup("41", _Fill) == _Fill(41)


class TestDeclaration:
    @pytest.mark.parametrize(
        ("annotation", "match"),
        [
            (Annotated[ts[_Order], Identity(id="nope")], "Bad.channel declares Identity.*_Order has no field 'nope'"),
            (Annotated[ts[_Order], Identity(id="order_id", timestamp="when")], "_Order has no field 'when'"),
            (Annotated[ts[int], Identity()], "is not a pydantic model, dataclass, csp.Struct or msgspec.Struct"),
            (Annotated[dict[str, ts[list[_Fill]]], Identity()], "_Fill has no field 'id'"),
            (Annotated[ts[_Unresolved], Identity()], "Bad.channel declares Identity.*annotations of _Unresolved cannot be resolved"),
        ],
    )
    def test_the_record_type_has_to_have_the_declared_fields(self, annotation, match):
        with pytest.raises(TypeError, match=match):
            type("Bad", (GatewayChannels,), {"__annotations__": {"channel": annotation}, "channel": None})

    @pytest.mark.parametrize(
        "annotation", [Annotated[ts[_Order | None], Identity(id="order_id")], Annotated[ts[list[_Order | None]], Identity(id="order_id")]]
    )
    def test_a_record_type_that_may_be_none_is_accepted(self, annotation):
        channels = type("Good", (GatewayChannels,), {"__annotations__": {"channel": annotation}, "channel": None})
        assert channels.identity_of("channel").id == "order_id"

    def test_frozen(self):
        from pydantic import BaseModel, ConfigDict, Field

        class FrozenModel(BaseModel):
            model_config = ConfigDict(frozen=True)
            id: str = ""

        class FrozenId(BaseModel):
            id: str = Field("", frozen=True)
            x: int = 0

        class FrozenSpec(msgspec.Struct, frozen=True):
            id: str = ""

        assert all(Identity().frozen(cls) for cls in (FrozenModel, FrozenId, FrozenSpec))
        assert not Identity().frozen(_Quote) and not Identity(id="ref").frozen(_Fill) and not Identity(id="order_id").frozen(_Order)

    def test_renew_keeps_the_type_of_the_id(self):
        fill = _Fill(1)
        Identity(id="ref").renew(fill, id=True)
        assert type(fill.ref) is int and fill.ref != 1
        order = _Order("old")
        Identity(id="order_id").renew(order, id=True)
        assert type(order.order_id) is str and order.order_id != "old"

    def test_a_record_that_cannot_be_changed(self):
        @dataclasses.dataclass(frozen=True)
        class Frozen:
            id: str = ""

        with pytest.raises(TypeError, match="A Frozen cannot be given a new id or timestamp"):
            Identity().renew(Frozen("a"), id=True)
