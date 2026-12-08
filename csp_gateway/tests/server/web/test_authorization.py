"""Routes ask the `MountPrincipalMiddleware` authorizer before reading, sending, staging, or releasing."""

import logging
import time
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.websockets import WebSocketDisconnect

from csp_gateway import (
    Gateway,
    GatewaySettings,
    MountControls,
    MountFieldRestRoutes,
    MountPerspectiveTables,
    MountRestRoutes,
    MountStagingPanel,
    MountWebSocketRoutes,
)
from csp_gateway.server.demo import ExampleData, ExampleGatewayChannels, ExampleModule
from csp_gateway.server.gateway.csp.stage import StagingAction
from csp_gateway.server.middleware.principal import MountPrincipalMiddleware
from csp_gateway.server.middleware.principals import ApiKey, Principal, PrincipalStore
from csp_gateway.server.modules.web.websocket import MountWebSocketRoutes as WebSocketModule
from csp_gateway.server.web.authorization import ALLOW, Authorizer, Decision, authorize_identity

try:
    import spaday  # noqa: F401
    import transports  # noqa: F401
except ImportError:
    HAS_UI = False
else:
    HAS_UI = True

# The spaday UI's dependencies are optional, so only the tests that need the UI skip without them
needs_ui = pytest.mark.skipif(not HAS_UI, reason="spaday UI dependencies are not installed")

ALICE = {"token": "alice-token"}
BOB = {"token": "bob-token"}
STAGE = "/api/v1/stage/example-with-stage"


class RuleAuthorizer(Authorizer):
    """Allows `verb:channel` pairs listed per principal, and refuses any item whose `y` is "blocked"."""

    rules: dict[str, list[str]] = {}

    def authorize(self, principal, verb, channel, item: Any = None) -> Decision:
        if getattr(item, "y", None) == "blocked":
            return Decision(allowed=False, reason="blocked item")
        if channel == "never_ticks":
            return Decision(allowed=False)
        if principal is not None and f"{verb}:{channel}" in self.rules.get(principal.id, []):
            return ALLOW
        return Decision(allowed=False, reason=f"{verb} {channel} refused")


@pytest.fixture(scope="class")
def gateway(free_port):
    middleware = MountPrincipalMiddleware(
        store=PrincipalStore(
            principals=[Principal(id="alice"), Principal(id="bob")],
            api_keys=[ApiKey(principal_id="alice", token="alice-token"), ApiKey(principal_id="bob", token="bob-token")],
        ),
        authorizer=RuleAuthorizer(
            rules={
                "alice": [
                    "read:example",
                    "send:example",
                    "read:example_with_state",
                    "read:example_with_state_multiple",
                    "send:controls",
                    "send:basket",
                    "read:metadata",
                    "read:*",
                    "read:example_with_stage",
                    "stage:example_with_stage",
                    "approve:example_with_stage",
                ],
                "bob": ["read:example_list", "stage:example_with_stage"],
            }
        ),
    )
    gateway = Gateway(
        modules=[
            ExampleModule(),
            MountPerspectiveTables(),
            MountRestRoutes(force_mount_all=True),
            MountFieldRestRoutes(fields=[ExampleGatewayChannels.metadata]),
            MountWebSocketRoutes(),
            MountControls(),
            MountStagingPanel(),
            middleware,
        ],
        channels=ExampleGatewayChannels(),
        settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
    )
    gateway.start(rest=True, ui=HAS_UI, _in_test=True)
    try:
        yield gateway
    finally:
        gateway.stop()


@pytest.fixture(scope="class")
def client(gateway):
    client = TestClient(gateway.web_app.get_fastapi())
    for _ in range(100):
        if client.get("/api/v1/last/example", headers=ALICE).json():
            break
        time.sleep(0.1)
    return client


def _refused(response, reason: str) -> bool:
    return response.status_code == 403 and response.json()["detail"] == reason


class TestAuthorization:
    def test_reads(self, client):
        assert client.get("/api/v1/last/example", headers=ALICE).status_code == 200
        assert _refused(client.get("/api/v1/last/example", headers=BOB), "read example refused")
        assert _refused(client.get("/api/v1/next/example", headers=BOB), "read example refused")
        assert _refused(client.get("/api/v1/next/basket", headers=BOB), "read basket refused")
        assert _refused(client.get("/api/v1/next/basket/A", headers=BOB), "read basket refused")
        assert client.get("/api/v1/state/example-with-state", headers=ALICE).status_code == 200
        assert _refused(client.get("/api/v1/state/example-with-state", headers=BOB), "read example_with_state refused")
        assert _refused(client.get("/api/v1/last/basket", headers=BOB), "read basket refused")
        assert _refused(client.get("/api/v1/last/basket/A", headers=BOB), "read basket refused")
        assert client.get("/api/v1/field/metadata", headers=ALICE).status_code == 200
        assert _refused(client.get("/api/v1/field/metadata", headers=BOB), "read metadata refused")
        # Without a reason, the refusal says what was refused
        assert _refused(client.get("/api/v1/last/never_ticks", headers=ALICE), "Not allowed to read never_ticks")

    def test_state_alias_is_checked_as_its_channel(self, client):
        assert client.get("/api/v1/state/example_with_state_alternative", headers=ALICE).status_code == 200
        assert _refused(client.get("/api/v1/state/example_with_state_alternative", headers=BOB), "read example_with_state_multiple refused")

    def test_lookup(self, client):
        record = client.get("/api/v1/last/example", headers=ALICE).json()[0]
        # Records are found by type, so a lookup through any channel could return this one
        assert client.get(f"/api/v1/lookup/example/{record['id']}", headers=ALICE).status_code == 200
        assert _refused(client.get(f"/api/v1/lookup/example_list/{record['id']}", headers=BOB), "read * refused")
        assert client.get(f"/api/v1/lookup/id/{record['id']}", headers=ALICE).status_code == 200
        assert _refused(client.get(f"/api/v1/lookup/id/{record['id']}", headers=BOB), "read * refused")

    def test_sends_are_checked_per_item(self, client):
        assert client.post("/api/v1/send/example", json={"x": 1}, headers=ALICE).status_code == 200
        assert _refused(client.post("/api/v1/send/example", json={"x": 1}, headers=BOB), "send example refused")
        assert _refused(client.post("/api/v1/send/example", json=[{"x": 1}, {"x": 2, "y": "blocked"}], headers=ALICE), "blocked item")
        # An empty send is still checked
        assert _refused(client.post("/api/v1/send/example", json=[], headers=BOB), "send example refused")

    def test_basket_sends(self, client):
        assert client.post("/api/v1/send/basket/A", json={"x": 1}, headers=ALICE).status_code == 200
        assert _refused(client.post("/api/v1/send/basket/A", json={"x": 1, "y": "blocked"}, headers=ALICE), "blocked item")
        assert client.post("/api/v1/send/basket", json={"A": {"x": 1}}, headers=ALICE).status_code == 200
        assert _refused(client.post("/api/v1/send/basket", json={"A": {"x": 1}, "B": {"x": 1, "y": "blocked"}}, headers=ALICE), "blocked item")
        assert _refused(client.post("/api/v1/send/basket", json={"A": {"x": 1}}, headers=BOB), "send basket refused")

    def test_staging(self, client):
        assert client.post(STAGE, json={"x": 1}, headers=BOB).status_code == 200
        assert _refused(client.post(STAGE, json={"x": 1, "y": "blocked"}, headers=BOB), "blocked item")
        assert _refused(client.get(STAGE, headers=BOB), "read example_with_stage refused")
        assert _refused(client.put(STAGE, headers=BOB), "read example_with_stage refused")
        # Releasing or rejecting needs `approve`, even for records the caller staged
        assert _refused(client.patch(STAGE, headers=BOB), "approve example_with_stage refused")
        assert _refused(client.post(f"{STAGE}/reject", headers=BOB), "approve example_with_stage refused")
        assert client.get(STAGE, headers=ALICE).status_code == 200
        assert client.patch(STAGE, headers=ALICE).status_code == 200
        # With nothing staged, releasing and rejecting are still checked
        assert _refused(client.patch(STAGE, headers=BOB), "approve example_with_stage refused")
        assert _refused(client.post(f"{STAGE}/reject", headers=BOB), "approve example_with_stage refused")
        assert client.post(f"{STAGE}/reject", headers=ALICE).status_code == 200
        # Removing nothing is asked about once
        assert _refused(client.request("DELETE", STAGE, headers=BOB), "approve example_with_stage refused")
        assert client.request("DELETE", STAGE, headers=ALICE).status_code == 200

    def test_removing_staged_records(self, client, gateway):
        (bobs,) = client.post(STAGE, json={"x": 4}, headers=BOB).json().values()
        (alices,) = client.post(STAGE, json={"x": 5}, headers=ALICE).json().values()
        # Removing another principal's record rejects it, which needs `approve`
        assert _refused(client.request("DELETE", STAGE, json={"id": alices[-1]["id"]}, headers=BOB), "approve example_with_stage refused")
        # Clearing every area is checked against each record it would drop, and a refusal changes nothing
        assert _refused(client.request("DELETE", f"{STAGE}?id=", headers=BOB), "approve example_with_stage refused")
        assert len(next(iter(client.put(STAGE, headers=ALICE).json().values()))) == 2
        # A submitter may withdraw its own record with `stage`
        assert client.request("DELETE", STAGE, json={"id": bobs[0]["id"]}, headers=BOB).status_code == 200
        # The authorizer sees each record, so a record it refuses cannot be cleared along with the rest
        gateway.channels.stage_add("example_with_stage", ExampleData(x=6, y="blocked"))
        assert _refused(client.request("DELETE", f"{STAGE}?id=", headers=ALICE), "blocked item")
        assert [record["x"] for records in client.put(STAGE, headers=ALICE).json().values() for record in records] == [5, 6]
        gateway.channels.stage_remove("example_with_stage", staging_ids=[])

    def test_staging_records_submitter_and_approver(self, client, gateway):
        # The hook that feeds the channel's `StagingEvent` stream
        stage = gateway.channels._stages["example_with_stage"]
        events, on_event = [], stage._on_event
        stage._on_event = lambda batch: (events.extend(batch), on_event(batch))
        try:
            assert client.post(STAGE, json={"x": 2}, headers=BOB).status_code == 200
            (staged,) = client.post(STAGE, json={"x": 3}, headers=ALICE).json().values()
            assert [record["x"] for record in staged] == [2, 3]
            # Alice may approve Bob's record but not her own, and a refusal leaves the staging as it was
            assert _refused(client.patch(STAGE, headers=ALICE), "approve_own example_with_stage refused")
            assert _refused(client.post(f"{STAGE}/reject", headers=ALICE), "approve_own example_with_stage refused")
            assert [record["x"] for records in client.put(STAGE, headers=ALICE).json().values() for record in records] == [2, 3]
            assert client.request("DELETE", STAGE, json={"id": staged[1]["id"]}, headers=ALICE).status_code == 200
            assert client.post(f"{STAGE}/reject", headers=ALICE).status_code == 200
            assert client.put(STAGE, headers=ALICE).json() == {}
        finally:
            stage._on_event = on_event
        recorded = [(action, [item.x for item in items], principal) for action, _, items, principal in events]
        assert recorded == [
            (StagingAction.CREATED, [], "bob"),
            (StagingAction.ADDED, [2], "bob"),
            (StagingAction.ADDED, [3], "alice"),
            (StagingAction.REMOVED, [3], "alice"),
            (StagingAction.REJECTED, [2], "alice"),
        ]

    @needs_ui
    def test_staging_panel_shows_readable_channels(self, client, gateway):
        panel = next(module for module in gateway.modules if isinstance(module, MountStagingPanel))
        assert client.post("/api/v1/stage/example-with-stage", json={"x": 7}, headers=BOB).status_code == 200
        alice = client.get("/api/v1/auth/whoami", headers=ALICE).json()
        bob = client.get("/api/v1/auth/whoami", headers=BOB).json()
        assert [area.channel for area in panel._snapshot(alice).areas] == ["example_with_stage"]
        assert panel._snapshot(bob).empty
        assert panel._snapshot(None).empty
        # Published per viewer, rather than one copy for everyone
        assert callable(gateway.web_app.ui._latest["staging"])
        client.patch("/api/v1/stage/example-with-stage", headers=ALICE)

    def test_controls(self, client):
        assert client.get("/api/v1/controls/heartbeat", headers=BOB).status_code == 200
        assert client.get("/api/v1/controls/stats", headers=ALICE).status_code == 200
        assert _refused(client.get("/api/v1/controls/stats", headers=BOB), "send controls refused")
        assert _refused(client.post("/api/v1/controls/shutdown", headers=BOB), "send controls refused")
        assert _refused(client.post("/api/v1/controls/stop", headers=BOB), "send controls refused")
        assert _refused(client.post("/api/v1/controls/start", headers=BOB), "send controls refused")

    def test_websocket(self, client, gateway, caplog):
        # One connection: the TestClient gives each connection its own event loop, and the websocket
        # module keeps serving data on the loop of the first one
        module = next(module for module in gateway.modules if isinstance(module, WebSocketModule))
        with (
            caplog.at_level(logging.INFO, logger="csp_gateway.server.modules.web.websocket"),
            client.websocket_connect("/api/v1/stream", headers=BOB) as websocket,
        ):
            websocket.send_json({"action": "subscribe", "channel": "example"})
            websocket.send_json({"action": "subscribe", "channel": "basket"})
            websocket.send_json({"action": "subscribe", "channel": "basket", "key": "B"})
            websocket.send_json({"action": "send", "channel": "example", "data": {"x": 1}})
            websocket.send_json({"action": "send", "channel": "example", "data": [{"x": 1, "y": "blocked"}]})
            websocket.send_json({"action": "subscribe", "channel": "heartbeat"})
            websocket.send_json({"action": "subscribe", "channel": "example_list"})
            # Messages are handled in order, so by the time example_list data arrives the refusals are done
            while websocket.receive_json()["channel"] != "example_list":
                pass
            subscribed = {channel for subscriptions in module._subscriptions.values() for channel, _ in subscriptions}
            assert subscribed == {"example_list", "heartbeat"}
        assert "Refused websocket read on example: read example refused" in caplog.text
        assert caplog.text.count("Refused websocket read on basket: read basket refused") == 2
        assert "Refused websocket send on example: send example refused" in caplog.text
        assert "Refused websocket send on example: blocked item" in caplog.text
        assert "heartbeat" not in caplog.text

    def test_perspective_needs_read_on_all_channels(self, client):
        with pytest.raises(WebSocketDisconnect) as exc, client.websocket_connect("/api/v1/perspective", headers=BOB) as websocket:
            websocket.receive_bytes()
        assert exc.value.code == 1008
        with client.websocket_connect("/api/v1/perspective", headers=ALICE):
            pass

    def test_default_authorizer_allows_everything(self):
        assert Authorizer().authorize(None, "approve", "anything", object()).allowed

    def test_misspelled_authorizer_settings_fail(self):
        with pytest.raises(ValidationError):
            MountPrincipalMiddleware(authorizer={"rules": {"bob": ["read:*"]}})

    @needs_ui
    @pytest.mark.asyncio
    async def test_ui_viewers_are_told_apart_by_principal(self, gateway):
        # Without AuthFilterMiddleware, the UI websocket's tenant is the identity the principal middleware recorded
        websocket = SimpleNamespace(state=SimpleNamespace(identity={"id": "bob", "groups": []}))
        tenant, identity = await gateway.web_app.ui._tenant_for(websocket)
        assert identity == {"id": "bob", "groups": []}
        assert tenant != (await gateway.web_app.ui._tenant_for(SimpleNamespace(state=SimpleNamespace())))[0]


class GroupAuthorizer(Authorizer):
    """Allows principals in the "readers" group."""

    def authorize(self, principal, verb, channel, item: Any = None) -> Decision:
        return ALLOW if "readers" in principal.groups else Decision(allowed=False, reason=f"{principal.id} is not a reader")


def _app_with(middleware) -> SimpleNamespace:
    return SimpleNamespace(state=SimpleNamespace(principal_middleware=middleware))


def test_authorize_identity_allows_everything_without_the_middleware():
    assert authorize_identity(SimpleNamespace(state=SimpleNamespace()), None, "read", "example") == ALLOW


def test_authorize_identity_uses_the_identity_groups():
    middleware = MountPrincipalMiddleware(store=PrincipalStore(principals=[Principal(id="carol")]), authorizer=GroupAuthorizer())
    app = _app_with(middleware)
    assert authorize_identity(app, {"id": "carol", "groups": ["readers"]}, "read", "example") == ALLOW
    assert authorize_identity(app, {"id": "carol", "groups": []}, "read", "example") == Decision(allowed=False, reason="carol is not a reader")


@pytest.mark.parametrize("identity", [None, {}, {"id": "nobody", "groups": ["readers"]}])
def test_authorize_identity_refuses_unknown_principals(identity):
    middleware = MountPrincipalMiddleware(store=PrincipalStore(principals=[Principal(id="carol")]), authorizer=GroupAuthorizer())
    assert authorize_identity(_app_with(middleware), identity, "read", "example") == Decision(allowed=False, reason="Unknown principal")
