"""Tests for the optional spaday UI provider (`Settings.UI_PROVIDER == "spaday"`)."""

import json
from datetime import timedelta
from enum import Enum, auto
from pathlib import Path

import csp
import pytest
from csp import ts
from fastapi.testclient import TestClient

from csp_gateway import (
    ChannelSelection,
    Gateway,
    GatewayChannels,
    GatewayModule,
    GatewaySettings,
    GatewayStruct,
    MountControls,
    MountPerspectiveTables,
    MountRestRoutes,
    MountSendForm,
)
from csp_gateway.server.middleware.api_key_external import MountExternalAPIKeyMiddleware
from csp_gateway.testing.mock_validators import mock_api_key_validator_by_user
from csp_gateway.utils import Controls

pytest.importorskip("spaday")

# Imported below the skip: both of these pull in spaday, which is an optional dependency.
from spaday.actions import SetField, field
from spaday.packages import ComponentPackage

from csp_gateway.server.web import spaday_ui


def _bare_ui():
    """A `GatewayUI` with just the attributes the component builders touch.

    The real one needs a running gateway; these tests only exercise tree construction.
    """
    from csp_gateway.server.web.spaday_ui import GatewayUI

    ui = object.__new__(GatewayUI)
    ui._store_seeds = {}
    ui._store_persistence = {}
    ui._settings = GatewaySettings()
    ui._workspace_tables = []
    return ui


@pytest.mark.parametrize("failed_asset", [False, True])
@pytest.mark.parametrize("custom_asset", [None, "js", "css"])
@pytest.mark.parametrize("loading_image", [None, "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg'/%3E"])
def test_spaday_lifecycle_boot_and_error_recovery_in_chromium(failed_asset, custom_asset, loading_image, tmp_path):
    from types import SimpleNamespace

    from spaday import element
    from spaday.components.shell import Region

    from csp_gateway.server.web.app import GatewayWebApp

    playwright = pytest.importorskip("playwright.sync_api")
    options = {f"CUSTOM_{custom_asset.upper()}": [f"/missing-custom.{custom_asset}"]} if custom_asset else {}
    web = GatewayWebApp(
        SimpleNamespace(modules=[]), None, GatewaySettings(UI=True, UI_PROVIDER="spaday", LOADING_IMAGE=loading_image, **options), ui=True
    )
    web.ui.add(Region.MAIN, element("wa-input", label="Ready control"))
    web._finalize()
    client = TestClient(web.app)
    with playwright.sync_playwright() as runtime:
        try:
            browser = runtime.chromium.launch(headless=True)
        except playwright.Error as failure:
            if "Executable doesn't exist" in str(failure):
                pytest.skip("Chromium is not installed")
            raise
        page = browser.new_page()
        page.add_init_script(
            "window.lifecycleEvents = []; for (const name of ['ready', 'error']) document.addEventListener('spaday:' + name, () => lifecycleEvents.push(name));"
        )
        pending = []

        def serve(route):
            if loading_image and route.request.url.endswith("/js/cdn/index.js"):
                pending.append(route)
                return
            if failed_asset and "/components/webawesome/cdn/" in route.request.url:
                route.abort()
                return
            response = client.get(route.request.url)
            route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

        page.route("http://csp-review.test/**", serve)
        try:
            page.goto("http://csp-review.test/", wait_until="commit")
            loader = page.locator("#gateway-startup-loader")
            if loading_image:
                playwright.expect(loader).to_be_visible()
                page.wait_for_function("document.readyState !== 'loading'")
                assert page.locator("spa-app").count() == 0
                assert page.evaluate("lifecycleEvents") == []
                assert pending
                for route in pending:
                    response = client.get(route.request.url)
                    route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)
            if failed_asset:
                playwright.expect(page.locator("#gateway-startup-error")).to_be_visible(timeout=12000)
                playwright.expect(page.get_by_role("link", name="Reload page")).to_be_visible()
                assert page.evaluate("lifecycleEvents") == ["error"]
            else:
                page.wait_for_function("lifecycleEvents.includes('ready')")
                playwright.expect(page.locator("wa-input")).to_be_visible()
                assert page.locator("wa-input").evaluate("element => !!element.shadowRoot")
                assert page.locator("#gateway-startup-error").count() == 0
            playwright.expect(loader).to_have_count(0)
            page.screenshot(path=str(tmp_path / "lifecycle.png"), full_page=True)
        finally:
            browser.close()


@pytest.mark.parametrize(
    "case",
    [
        "workspace",
        "early-ready",
        "early-error",
        "error",
        "logs",
        "logs-after-ready",
        "logs-return",
        "unknown-tab",
        "timeout",
        "timeout-recovery",
        "duplicate-ready",
    ],
)
def test_startup_loader_waits_for_workspace_only_in_chromium(case):
    from types import SimpleNamespace

    from spaday import element
    from spaday.components.shell import Region

    from csp_gateway.server.web.app import GatewayWebApp

    playwright = pytest.importorskip("playwright.sync_api")
    settings = GatewaySettings(UI=True, LOADING_IMAGE="/loader.svg", ROOT_PATH="/prefix", TITLE='A "B" <C>')
    web = GatewayWebApp(SimpleNamespace(modules=[]), None, settings, ui=True)
    stalled_workspace = case in {"logs-after-ready", "logs-return", "unknown-tab", "duplicate-ready"} or case.startswith("timeout")
    panel = web.ui.perspective_panel(route="/perspective", tables=["orders"]) if stalled_workspace else element("perspective-panel")
    web.ui.add(Region.MAIN, panel)
    web.ui.add_tab("logs", "Logs", element("p").text("Log contents"))
    web._finalize()
    client = TestClient(web.app)
    with playwright.sync_playwright() as runtime:
        try:
            browser = runtime.chromium.launch(headless=True)
        except playwright.Error as failure:
            if "Executable doesn't exist" in str(failure):
                pytest.skip("Chromium is not installed")
            raise
        page = browser.new_page(color_scheme="light")
        page.add_init_script(
            "localStorage.setItem('csp-gateway:dark', 'true'); window.shellReady = false; document.addEventListener('spaday:ready', () => shellReady = true)"
        )
        if case.startswith("timeout") or case in {"duplicate-ready", "logs", "logs-after-ready", "logs-return"}:
            page.clock.install()
        if stalled_workspace:
            page.route_web_socket("**/perspective", lambda socket: socket.on_message(lambda message: None))
        pending = []

        def respond(route):
            response = client.get(route.request.url)
            route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

        def serve(route):
            if route.request.url.endswith("/js/cdn/index.js"):
                pending.append(route)
            else:
                respond(route)

        page.route("http://csp-review.test/**", serve)
        try:
            initial_tab = "logs" if case in {"logs", "logs-return"} else "unknown" if case == "unknown-tab" else ""
            page.goto(f"http://csp-review.test/prefix/?tab={initial_tab}", wait_until="commit")
            loader = page.locator("#gateway-startup-loader")
            playwright.expect(loader).to_be_visible()
            playwright.expect(loader).to_have_attribute("aria-label", 'Loading A "B" <C>')
            playwright.expect(loader.locator("img")).to_have_attribute("src", "/prefix/loader.svg")
            assert loader.evaluate("el => getComputedStyle(el).backgroundColor") == "rgb(36, 37, 38)"
            assert loader.bounding_box() == {"x": 0, "y": 0, "width": 1280, "height": 720}
            page.wait_for_function("document.readyState !== 'loading'")
            if case == "early-ready":
                page.evaluate("document.dispatchEvent(new CustomEvent('perspective-ready'))")
                playwright.expect(loader).to_be_visible()
            if case == "early-error":
                page.evaluate("document.dispatchEvent(new CustomEvent('perspective-error', {detail: new Error('Early config failure')}))")
                playwright.expect(loader).to_have_count(0)
                playwright.expect(page.locator("#gateway-startup-error")).to_be_in_viewport()
                assert page.evaluate("shellReady") is False
            assert pending
            for route in pending:
                respond(route)
            page.wait_for_function("shellReady")
            if stalled_workspace:
                page.wait_for_function("!!document.querySelector('perspective-panel').viewer")
            if case == "unknown-tab":
                page.wait_for_function("!document.querySelector('#gateway-main-layout').dataset.activeTab")
                playwright.expect(loader).to_be_visible()
                page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready', {bubbles: true}))")
            if case == "duplicate-ready":
                page.evaluate("document.dispatchEvent(new CustomEvent('spaday:ready', {detail: {}}))")
                page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready', {bubbles: true}))")
                page.clock.fast_forward(10001)
            if case == "logs-return":
                playwright.expect(loader).to_have_count(0)
                page.locator("#gateway-main-layout").evaluate("layout => layout.openPanel('workspace')")
                page.wait_for_function("!document.querySelector('#gateway-main-layout').dataset.activeTab")
                page.clock.fast_forward(10001)
                playwright.expect(page.locator("#gateway-startup-error")).to_be_in_viewport()
                page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready', {bubbles: true}))")
            if case == "logs-after-ready":
                playwright.expect(loader).to_be_visible()
                page.locator("#gateway-main-layout").evaluate("layout => layout.openPanel('logs')")
                page.wait_for_function("document.querySelector('#gateway-main-layout').dataset.activeTab === 'logs'")
            if case in {"logs", "logs-after-ready"}:
                page.clock.fast_forward(10001)
                playwright.expect(page.locator("#gateway-startup-error")).to_have_count(0)
            if case.startswith("timeout"):
                playwright.expect(loader).to_be_visible()
                page.clock.fast_forward(10001)
                playwright.expect(loader).to_have_count(0)
                playwright.expect(page.get_by_role("link", name="Reload page")).to_be_visible()
                playwright.expect(page.locator("#gateway-startup-error")).to_be_in_viewport()
                assert "gateway-startup" not in (page.locator("#gateway-startup-error").get_attribute("class") or "").split()
                if case == "timeout":
                    page.locator("#gateway-main-layout").evaluate("layout => layout.openPanel('logs')")
                    page.wait_for_function("document.querySelector('#gateway-main-layout').dataset.activeTab === 'logs'")
                    playwright.expect(page.locator("#gateway-startup-error")).to_be_hidden()
                    page.locator("#gateway-main-layout").evaluate("layout => layout.openPanel('workspace')")
                    page.wait_for_function("!document.querySelector('#gateway-main-layout').dataset.activeTab")
                    playwright.expect(page.locator("#gateway-startup-error")).to_be_in_viewport()
                    page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready', {bubbles: true}))")
                else:
                    page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready', {bubbles: true}))")
            if case in {"workspace", "error", "early-error"}:
                if case != "early-error":
                    playwright.expect(loader).to_be_visible()
                if case == "error":
                    page.evaluate("document.dispatchEvent(new CustomEvent('perspective-error', {detail: new Error('Test failure')}))")
                    playwright.expect(page.get_by_role("link", name="Reload page")).to_be_visible()
                    playwright.expect(loader).to_have_count(0)
                page.evaluate("document.querySelector('perspective-panel').dispatchEvent(new CustomEvent('perspective-ready'))")
            playwright.expect(loader).to_have_count(0)
            playwright.expect(page.locator("#gateway-startup-error")).to_have_count(0)
            page.evaluate("document.dispatchEvent(new CustomEvent('perspective-error'))")
            playwright.expect(page.locator(".gateway-startup")).to_have_count(0)
        finally:
            browser.close()


def test_copy_shortcut_copies_the_selection_as_the_grid_shows_it_in_chromium():
    # TEMPORARY, with `COPY_SHORTCUT_SCRIPT`: remove with the next spaday-perspective release (after 0.10.0).
    playwright = pytest.importorskip("playwright.sync_api")
    with playwright.sync_playwright() as runtime:
        try:
            browser = runtime.chromium.launch(headless=True)
        except playwright.Error as failure:
            if "Executable doesn't exist" in str(failure):
                pytest.skip("Chromium is not installed")
            raise
        try:
            page = browser.new_page()
            # Stand-ins for the panel and one of its grids, with the panel's own handler behind ours.
            page.set_content(
                spaday_ui.COPY_SHORTCUT_SCRIPT
                + """<perspective-panel><perspective-viewer-datagrid slot="orders" tabindex="0"></perspective-viewer-datagrid>
                <input id="filter"></perspective-panel>
                <script>
                  window.calls = []; window.fallthrough = []; window.errors = []; window.selection = null; window.fail = false;
                  const panel = document.querySelector('perspective-panel');
                  panel.viewer = {getSelection: options => (calls.push(['getSelection', options]), selection)};
                  panel.copy = options => (calls.push(['copy', options]), fail ? Promise.reject(new Error('denied')) : Promise.resolve());
                  panel.addEventListener('keydown', event => event.key.toLowerCase() === 'c' && fallthrough.push(event.defaultPrevented), true);
                  document.addEventListener('perspective-copy-error', event => errors.push(event.detail.message));
                </script>"""
            )
            grid = page.locator("perspective-viewer-datagrid")

            def press(target, key="Control+c"):
                page.evaluate("calls.length = 0; fallthrough.length = 0; errors.length = 0")
                target.press(key)
                return page.evaluate("({calls, fallthrough, errors})")

            # Nothing selected: nothing is copied, and the panel's handler stands down.
            assert press(grid) == {"calls": [["getSelection", {"panel": "orders"}]], "fallthrough": [True], "errors": []}

            page.evaluate("selection = {start_row: 0, end_row: 2, start_col: 1, end_col: 2}")
            for key in ("Control+c", "Meta+c"):
                result = press(grid, key)
                assert result["calls"][-1] == ["copy", {"method": "plugin", "panel": "orders"}]
                assert result["fallthrough"] == [True]

            # A rejected copy is reported the way the panel reports its own.
            page.evaluate("fail = true")
            assert press(grid)["errors"] == ["denied"]

            # Inputs keep native copying, and other chords are left alone.
            assert press(page.locator("#filter")) == {"calls": [], "fallthrough": [False], "errors": []}
            assert press(grid, "Control+Shift+c")["calls"] == []
        finally:
            browser.close()


class Example(GatewayStruct):
    value: float


class ExampleChannels(GatewayChannels):
    example: ts[Example] = None


class ExampleModule(GatewayModule):
    @csp.node
    def _produce(self, trigger: ts[bool]) -> ts[Example]:
        if csp.ticked(trigger):
            return Example(value=1.0)

    def connect(self, channels: ExampleChannels) -> None:
        channels.set_channel("example", self._produce(csp.timer(interval=timedelta(seconds=0.1), value=True)))


class TestSpadayAuth:
    """The spaday page and tree must sit behind the same auth as the default UI (review finding #1)."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[
                ExampleModule(),
                MountRestRoutes(force_mount_all=True),
                MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_by_user),
            ],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_unauthenticated_does_not_serve_spaday(self, client: TestClient):
        # The auth middleware intercepts the page and tree (they carry the same dependencies as the
        # default UI), so an unauthenticated request never receives the spaday app or its tree.
        assert "spa-app" not in client.get("/").text
        assert not client.get("/tree.json").headers["content-type"].startswith("application/json")
        assert "installClipboardHandlers" not in client.get("/gateway-perspective.mjs").text

    def test_authenticated_page_declares_lifecycle_and_root_cleanup(self, client: TestClient):
        page = client.get("/?token=alice_key")
        assert page.status_code == 200
        assert "notify('mounted')" in page.text
        assert "notify('ready')" in page.text
        assert "onDispose: cleanup" in page.text
        assert "bootstrap timed out" in page.text
        assert "spaday:error" in page.text
        assert "Reload page" in page.text
        # TEMPORARY: remove with the next spaday-perspective release (after 0.10.0).
        assert spaday_ui.COPY_SHORTCUT_SCRIPT in page.text

    def test_lifecycle_waits_for_actual_authored_webawesome_controls(self, monkeypatch):
        from types import SimpleNamespace

        from spaday import element
        from spaday.components.shell import Region

        from csp_gateway.server.web.app import GatewayWebApp

        captured = {}
        original = spaday_ui._spaday_build_routes

        def capture(*args, **options):
            captured.update(options)
            return original(*args, **options)

        monkeypatch.setattr(spaday_ui, "_spaday_build_routes", capture)
        web = GatewayWebApp(SimpleNamespace(modules=[]), None, GatewaySettings(UI=True, UI_PROVIDER="spaday"), ui=True)
        web.ui.add(Region.MAIN, element("div", element("wa-input"), element("wa-select"), element("wa-option"), element("optional-widget")))
        web.ui.mount()
        required = set(captured["lifecycle"].elements)
        assert {"wa-button", "wa-icon", "wa-input", "wa-select", "wa-option"} <= required
        assert "optional-widget" not in required

    def test_lifecycle_setup_does_not_evaluate_contributions_or_require_unknown_wa_tags(self, monkeypatch):
        from types import SimpleNamespace

        from spaday import element
        from spaday.components.shell import Region

        from csp_gateway.server.web.app import GatewayWebApp

        captured = {}

        def capture(*args, **options):
            captured.update(options)
            return []

        def contribution():
            pytest.fail("Page contributions must stay lazy until a request")

        monkeypatch.setattr(spaday_ui, "_spaday_build_routes", capture)
        web = GatewayWebApp(SimpleNamespace(modules=[]), None, GatewaySettings(UI=True, UI_PROVIDER="spaday"), ui=True)
        web.ui.add(Region.MAIN, contribution)
        web.ui.add(Region.MAIN, element("wa-not-defined"))
        web.ui.mount()
        assert "wa-not-defined" not in captured["lifecycle"].elements

    def test_authenticated_serves_spaday(self, client: TestClient):
        # With a valid key the page renders (200) and the tree is JSON — the provider-gated smoke test.
        page = client.get("/?token=alice_key")
        assert page.status_code == 200
        assert "spa-app" in page.text
        tree = client.get("/tree.json?token=alice_key")
        assert tree.status_code == 200
        assert tree.headers["content-type"].startswith("application/json")
        assert '"Spaday"' in tree.text
        assert "gateway-perspective.mjs" not in page.text
        assert client.get("/gateway-perspective.mjs?token=alice_key").status_code == 404

    def test_session_cookie_serves_the_tree(self, client: TestClient):
        # The browser only carries a token on the request that logs it in. Every fetch the page then
        # makes for itself -- the tree above all -- goes out with just the session cookie, so a
        # cookie the gateway will not take back leaves the page shell up and the app dead.
        client.cookies.clear()
        client.get("/login?token=alice_key")
        assert client.cookies.get("token"), "login should leave a session cookie behind"
        tree = client.get("/tree.json")
        assert tree.status_code == 200
        assert tree.headers["content-type"].startswith("application/json")
        client.cookies.clear()

    def test_auth_pages_are_spaday_pages(self, client: TestClient):
        # With the spaday provider the login and logout pages are spaday pages too, so nothing on
        # the UI path is rendered from the Jinja templates the legacy frontend still uses.
        for path in ("/login", "/logout"):
            page = client.get(path)
            assert page.status_code == 200
            assert "<form" not in page.text, f"{path} should not be a server-rendered form"
            # The tree is inlined, so the page is a single response over the main page's own asset
            # mounts: it adds no route, and nothing it needs is readable before authenticating.
            assert "const node = " in page.text, f"{path} should carry its tree inline"
            assert "tree.json" not in page.text, f"{path} should not fetch a tree"
            assert "/js/cdn/index.js" in page.text, f"{path} should load the shared runtime"

    def test_unauthenticated_request_is_sent_to_the_login_page(self, client: TestClient):
        client.cookies.clear()
        response = client.get("/", follow_redirects=False)
        assert response.status_code == 307
        # The reason rides the query string, which the login page reads into its callout.
        assert response.headers["location"].startswith("/login?error=")


class TwoSendChannels(GatewayChannels):
    alpha: ts[Example] = None
    beta: ts[Example] = None


class TwoSendModule(GatewayModule):
    @csp.node
    def _tick(self, trigger: ts[bool]) -> ts[Example]:
        if csp.ticked(trigger):
            return Example(value=1.0)

    def connect(self, channels: TwoSendChannels) -> None:
        trig = csp.timer(interval=timedelta(seconds=0.1), value=True)
        channels.set_channel("alpha", self._tick(trig))
        channels.set_channel("beta", self._tick(trig))
        channels.add_send_channel("alpha")
        channels.add_send_channel("beta")


class TestSpadaySendFormSelection:
    """The send panel only offers channels whose send route is mounted (review finding #4)."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        # `beta` has a send adapter but its send route is not mounted, so no form should be shown for it.
        return Gateway(
            modules=[
                TwoSendModule(),
                MountRestRoutes(mount_send=ChannelSelection(include=["alpha"])),
                MountSendForm(mount_send=ChannelSelection(include=["alpha"])),
            ],
            channels=TwoSendChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_only_mounted_send_channel_has_a_form(self, client: TestClient):
        tree = client.get("/tree.json").text
        assert "alpha" in tree
        assert "beta" not in tree


class SendableModule(GatewayModule):
    @csp.node
    def _tick(self, trigger: ts[bool]) -> ts[Example]:
        if csp.ticked(trigger):
            return Example(value=1.0)

    def connect(self, channels: ExampleChannels) -> None:
        channels.set_channel("example", self._tick(csp.timer(interval=timedelta(seconds=0.1), value=True)))
        channels.add_send_channel("example")


class TestSpadayRootPath:
    """Provider-generated URLs are prefixed with ROOT_PATH for reverse-proxy sub-path serving (finding #3)."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[SendableModule(), MountRestRoutes(force_mount_all=True), MountSendForm()],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday", ROOT_PATH="/watchtower", FAVICON='/custom/icon.svg?x="a"&y=1'),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_page_assets_prefixed(self, client: TestClient):
        # The page's own runtime/asset URLs (/js, wasm) carry the ROOT_PATH prefix.
        assert "/watchtower/js" in client.get("/").text
        assert "/watchtower/spaday-navigation.js" in client.get("/").text
        assert client.get("/watchtower/gateway-perspective.mjs").status_code == 404
        assert '<link rel="icon" href="/watchtower/custom/icon.svg?x=&quot;a&quot;&amp;y=1">' in client.get("/").text

    def test_module_urls_prefixed(self, client: TestClient):
        # A module-generated action URL (the send POST) is prefixed in the component tree.
        assert "/watchtower/api/v1/send/example" in client.get("/tree.json").text


class Order(GatewayStruct):
    symbol: str
    secret: str


class BasketKey(Enum):
    A = auto()
    B = auto()


class DetailChannels(GatewayChannels):
    orders: ts[Order] = None
    basket: dict[BasketKey, ts[Order]] = None


class DetailModule(GatewayModule):
    @csp.node
    def _order(self, trigger: ts[bool]) -> ts[Order]:
        if csp.ticked(trigger):
            return Order(symbol="AAPL", secret="hidden")

    def connect(self, channels: DetailChannels) -> None:
        trig = csp.timer(interval=timedelta(seconds=0.1), value=True)
        channels.set_channel("orders", self._order(trig))
        channels.add_send_channel("orders")
        channels.set_channel("basket", self._order(trig), BasketKey.A)
        channels.set_channel("basket", self._order(trig), BasketKey.B)
        channels.add_send_channel("basket", BasketKey.A)
        channels.add_send_channel("basket", BasketKey.B)


class TestSpadaySendFormDetails:
    """Send-form field overrides and dict-basket keyed URLs (finding #4 test gaps)."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[
                DetailModule(),
                MountRestRoutes(force_mount_all=True),
                MountSendForm(form_overrides={"symbol": {"label": "Ticker"}, "secret": {"exclude": True}}),
            ],
            channels=DetailChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_field_overrides(self, client: TestClient):
        tree = client.get("/tree.json").text
        assert "Ticker" in tree  # `symbol` relabelled via form_overrides
        assert "secret" not in tree  # `secret` excluded via form_overrides (id/timestamp are always filtered)

    def test_keyed_basket_url(self, client: TestClient):
        # A dict-basket send targets /send/{channel}/{key}: the base URL + the per-channel key field bind.
        tree = client.get("/tree.json").text
        assert "/api/v1/send/basket" in tree
        assert "send_key_basket" in tree

    def test_send_channel_descriptors(self, client: TestClient, gateway):
        descriptors = gateway.channels.send_channel_descriptors()

        assert [(descriptor.channel, descriptor.model, descriptor.is_dict_basket, descriptor.keys) for descriptor in descriptors] == [
            ("orders", Order, False, []),
            ("basket", Order, True, ["A", "B"]),
        ]


class TestDefaultLayout:
    """The generated layout is a Perspective 5 whole-element config."""

    def test_panel_uses_component_auto_pause_default(self):
        panel = _bare_ui().perspective_panel(route="/perspective", tables=["orders"])
        assert "autopause" not in panel.to_node()["props"]

    def test_one_datagrid_panel_per_table(self):
        from csp_gateway.server.web.spaday_ui import GatewayUI

        layout = GatewayUI._default_layout(["orders", "fills"])
        assert layout["layout"] == {"type": "tab-layout", "tabs": ["CSP_GATEWAY_0", "CSP_GATEWAY_1"], "selected": 0}
        assert layout["panels"] == {
            "CSP_GATEWAY_0": {"table": "orders", "plugin": "Datagrid", "title": "orders"},
            "CSP_GATEWAY_1": {"table": "fills", "plugin": "Datagrid", "title": "fills"},
        }

    def test_schemas_add_legacy_parity_sort_and_columns(self):
        # Legacy-UI parity: timestamp sorts descending and the id column is hidden.
        from csp_gateway.server.web.spaday_ui import GatewayUI

        layout = GatewayUI._default_layout(
            ["orders"],
            schemas={"orders": {"id": "string", "timestamp": "datetime", "price": "float"}},
        )
        panel = layout["panels"]["CSP_GATEWAY_0"]
        assert panel["sort"] == [["timestamp", "desc"]]
        assert panel["columns"] == ["timestamp", "price"]

    def test_schema_without_timestamp_or_id_stays_bare(self):
        from csp_gateway.server.web.spaday_ui import GatewayUI

        layout = GatewayUI._default_layout(["orders"], schemas={"orders": {"price": "float"}})
        panel = layout["panels"]["CSP_GATEWAY_0"]
        assert "sort" not in panel
        assert "columns" not in panel

    def test_custom_default_layout_replaces_generated_layout(self):
        from csp_gateway.server.web.spaday_ui import GatewayUI

        ui = object.__new__(GatewayUI)
        ui._store_seeds = {}
        ui._store_persistence = {}
        ui._settings = GatewaySettings()
        custom = {
            "layout": {"type": "tab-layout", "tabs": ["custom"]},
            "panels": {"custom": {"table": "orders", "plugin": "X Bar"}},
        }

        panel = ui.perspective_panel(route="/perspective", tables=["orders"], default_layout=custom)
        layout = panel.to_node()["bindings"]["config"]["compute"]["fields"]["layout"]

        # The layout is a cond chain (focus branches, then the saved layout); the final `else` is
        # the default, and it is the supplied one rather than a generated CSP_GATEWAY_* layout.
        while layout.get("expr") == "cond":
            layout = layout["else"]
        assert layout["value"] == custom


class TestTableOptions:
    """Per-table `architecture` reaches the panel, which is what mirrors a `client-server` table
    into a local worker instead of reading it off the websocket."""

    @staticmethod
    def _table_specs(panel):
        return panel.to_node()["bindings"]["config"]["compute"]["fields"]["tables"]["value"]

    def test_tables_without_options_stay_plain_names(self):
        panel = _bare_ui().perspective_panel(route="/perspective", tables=["orders"])
        assert self._table_specs(panel) == ["orders"]

    def test_channel_defaults_and_storage_are_configured_from_python(self):
        ui = _bare_ui()
        channels = {"orders": {"table": "orders", "columns": ["quantity"]}}
        panel = ui.perspective_panel(route="/perspective", tables=["orders"], channels=channels)
        fields = panel.to_node()["bindings"]["config"]["compute"]["fields"]
        assert fields["channels"]["value"] == channels
        # spaday-perspective 0.9 applies the page theme to every panel, so there is no master theme.
        assert "master_theme" not in fields
        assert ui._store_persistence == {"saved_layout": "csp_gateway_demo_config"}
        ui.persist_store(legacy_layout="old-layout")
        assert ui._store_persistence["legacy_layout"] == "old-layout"

    def test_options_are_merged_into_the_table_spec(self):
        panel = _bare_ui().perspective_panel(
            route="/perspective",
            tables=["orders", "fills"],
            table_options={"orders": {"architecture": "client-server", "index": "id", "limit": 20}},
        )

        # A table with no options is still sent as a bare name.
        assert self._table_specs(panel) == [
            {"name": "orders", "architecture": "client-server", "index": "id", "limit": 20},
            "fills",
        ]

    def test_module_reports_effective_architecture_only(self):
        # The client-side replica inherits its index and limit from the server table, so the panel is
        # sent neither; an explicit index would apply to the replica instead.
        module = MountPerspectiveTables(
            channel_selection=["example"],
            default_architecture="server",
            architectures={"example": "client-server"},
            indexes={"example": "id"},
        )
        assert module._ui_table_options("example") == {"architecture": "client-server"}

        module = MountPerspectiveTables(channel_selection=["example"], limits={"example": 5}, default_index="id")
        assert module._ui_table_options("example") == {"architecture": "client-server"}

        module = MountPerspectiveTables(channel_selection=["example"], indexes={"example": ["a", "b"]})
        assert module._ui_table_options("example") == {"architecture": "client-server"}

    def test_server_views_do_not_get_the_default_index(self):
        module = MountPerspectiveTables(default_index="id", server_views={"by_g": {"table": "base", "group_by": ["g"], "group_rollup_mode": "flat"}})
        assert module._ui_table_options("by_g") == {"architecture": "client-server"}


class TestActionFailureToast:
    """`post_button`/`confirm_button` POSTs are otherwise fire-and-forget, so a rejection has to
    reach the user somehow."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[ExampleModule(), MountRestRoutes(force_mount_all=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_post_button_captures_the_result(self):
        node = json.dumps(_bare_ui().post_button("Go", "/api/v1/go").to_node())
        assert '"result": "action_result"' in node

    def test_confirm_button_captures_the_result(self):
        node = json.dumps(_bare_ui().confirm_button("Shutdown", "/api/v1/controls/shutdown").to_node())
        assert '"result": "action_result"' in node

    def test_page_has_a_toast_that_only_fires_on_failure(self, client: TestClient):
        tree = client.get("/tree.json").text

        assert '"spa-toast"' in tree
        assert "Request failed (HTTP " in tree
        # `action_result` is unset until the first call, so the guard keeps the toast quiet on load.
        assert "action_result.ok" in tree and "action_result.status" in tree


class ControlsChannels(ExampleChannels):
    controls: ts[Controls] = None


class TestGraphControls:
    """Start/Stop Graph stay in the settings drawer and are disabled from the heartbeat's status."""

    @staticmethod
    def _tree(free_port, **controls) -> str:
        gateway = Gateway(
            modules=[ExampleModule(), MountRestRoutes(force_mount_all=True), MountControls(**controls)],
            channels=ControlsChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )
        gateway.start(rest=True, ui=True, _in_test=True, defer=True)
        try:
            return TestClient(gateway.web_app.get_fastapi()).get("/tree.json").text
        finally:
            gateway.stop()

    def test_buttons_follow_heartbeat_status(self, free_port):
        tree = self._tree(free_port)

        assert '"spa-each"' in tree and "graph.body" in tree
        assert "/api/v1/controls/heartbeat" in tree
        # Refreshed when the drawer opens, filtered to the drawer's own `wa-show`
        assert '"wa-show"' in tree and "target.id" in tree
        assert '"disabled"' in tree and '"waiting"' in tree

    def test_buttons_stay_enabled_without_heartbeat(self, free_port):
        tree = self._tree(free_port, mount_heartbeat=False)

        assert "Start Graph" in tree and "Stop Graph" in tree
        assert "graph.body" not in tree and '"wa-show"' not in tree

    def test_confirm_button_disabled_and_then(self):
        node = json.dumps(_bare_ui().confirm_button("Start", "/api/v1/controls/start", disabled=field("off"), then=SetField("done", True)).to_node())
        assert '"off"' in node and '"done"' in node


class TestWorkspaceSignals:
    """`perspective-error` reaches a toast, and `perspective-ready` gates the layout buttons."""

    def test_errors_are_reported_in_a_toast(self):
        panel = _bare_ui().perspective_panel(route="/perspective", tables=["orders"]).to_node()
        node = json.dumps(panel)

        assert "perspective-error" in node and '"notify"' in node
        assert panel["events"]["perspective-error"]["method"] == "notify"
        # The detail is an Error for JS failures and a bare string from Perspective itself.
        assert "detail.message" in node and '"path": "detail"' in node

    def test_copy_errors_are_reported_in_a_toast(self):
        panel = _bare_ui().perspective_panel(route="/perspective", tables=["orders"]).to_node()
        guard = panel["events"]["perspective-copy-error"]
        from spaday.actions import concat, eq, event_prop, not_

        # Ctrl+C with nothing selected is rejected by the viewer's `copy`; that is not an error to show.
        assert guard["cond"] == not_(eq(event_prop("detail.message"), "Nothing is selected")).to_dict()
        action = guard["then"]
        assert action["method"] == "notify"
        assert action["target"] == {"ref": "id", "id": "gateway-toasts"}
        assert action["args"][0]["fields"]["message"] == concat("Copy failed: ", event_prop("detail.message")).to_dict()
        assert action["args"][0]["fields"]["tone"] == {"expr": "lit", "value": "danger"}

    def test_ready_is_recorded_and_seeded_false(self):
        ui = _bare_ui()
        node = json.dumps(ui.perspective_panel(route="/perspective", tables=["orders"]).to_node())

        assert "perspective-ready" in node
        assert ui._store_seeds["perspective_ready"] is False
        assert json.loads(node)["events"]["perspective-ready"] == {
            "kind": "set-field",
            "field": "perspective_ready",
            "value": {"expr": "lit", "value": True},
        }

    def test_layout_buttons_wait_for_the_workspace(self):
        ui = _bare_ui()
        for button in (ui.save_layout_button(), ui.download_layout_button()):
            assert "perspective_ready" in json.dumps(button.to_node()["bindings"]["disabled"])


class TestGraphFocus:
    """Clicking a channel in the graph shows that one table in the workspace."""

    def test_no_action_without_a_workspace(self):
        assert _bare_ui().focus_table_action() is None

    def test_action_is_guarded_by_the_workspace_tables(self):
        ui = _bare_ui()
        ui.perspective_panel(route="/perspective", tables=["orders", "fills"])
        action = ui.focus_table_action().to_dict()

        # Only the workspace's own tables focus anything, so clicking a module node is a no-op.
        assert [branch["b"]["value"] for branch in action["cond"]["of"]] == ["orders", "fills"]
        assert action["cond"]["expr"] == "any"
        # Focusing also brings the workspace back to the front.
        assert '"openPanel"' in json.dumps(action["then"]) and '"workspace"' in json.dumps(action["then"])

    def test_layout_has_a_focus_branch_per_table(self):
        ui = _bare_ui()
        node = json.dumps(ui.perspective_panel(route="/perspective", tables=["orders", "fills"]).to_node())

        assert node.count('"name": "graph_focus"') == 2
        assert ui._store_seeds["graph_focus"] == ""

    def test_selecting_a_layout_clears_the_focus(self):
        change = _bare_ui().layout_selector({}).to_node()["events"]["change"]

        # Picking a layout has to drop the focus, or the focused table would outrank the choice.
        cleared = [a for a in change["actions"] if a.get("field") == "graph_focus"]
        assert cleared and cleared[0]["value"] == {"expr": "lit", "value": ""}


class TestDarkBoot:
    """The page seeds `dark` from the browser's prefers-color-scheme, like the legacy UI."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[ExampleModule(), MountRestRoutes(force_mount_all=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_dark_seed_is_client_evaluated(self, client: TestClient):
        page = client.get("/").text
        assert '"dark": (matchMedia("(prefers-color-scheme: dark)").matches)' in page

    def test_dark_choice_persists_across_reloads(self, client: TestClient):
        # A manual toggle is stored and overrides the browser preference on the next load (legacy parity).
        page = client.get("/").text
        assert 'localStorage.getItem("csp-gateway:dark")' in page
        assert (
            'cleanups.push(store.subscribe("dark", (v) => { try { localStorage.setItem("csp-gateway:dark", JSON.stringify(v)); } catch {} }));'
            in page
        )


class TestSpadayPerspectiveLayoutActions:
    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[ExampleModule(), MountPerspectiveTables()],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_layout_actions_are_available_without_server_layouts(self, client: TestClient):
        tree = client.get("/tree.json").text
        assert "Custom Layout" in tree
        assert "gateway-layout-selector" in tree
        assert "layout_view" in tree
        assert "Save current layout" in tree
        assert '"method": "saveClean"' in tree
        assert "Download layout" in tree
        assert '"kind": "download"' in tree

    def test_layout_actions_are_declarative(self, client: TestClient):
        # the handlers formerly shipped in actions.js are serializable actions in the tree now
        page = client.get("/").text
        assert "actions.js" not in page
        assert "cspGatewayCustomLayout" not in page
        assert 'localStorage.getItem("csp_gateway_demo_config")' in page
        assert 'store.subscribe("saved_layout",' in page
        assert 'localStorage.setItem("csp_gateway_demo_config", JSON.stringify(v))' in page
        assert client.get("/components/csp-gateway/actions.js").status_code == 404
        tree = client.get("/tree.json").text
        # save: clean-save the workspace, persist it, and switch the selector to the custom layout
        assert '"target": {"ref": "id", "id": "gateway-workspace"}, "method": "saveClean", "result": "custom_layout"' in tree
        assert '"kind": "set-field", "field": "saved_layout", "value": {"expr": "field", "name": "custom_layout"}' in tree
        assert '"kind": "set-field", "field": "layout_view", "value": {"expr": "lit", "value": "Custom Layout"}' in tree
        # download: clean-save, then offer the result as a client-side file
        assert '"method": "saveClean", "result": "download_layout"' in tree
        assert (
            '"kind": "download", "filename": {"expr": "lit", "value": "layout.json"}, "value": {"expr": "field", "name": "download_layout"}' in tree
        )

    def test_layout_download_is_a_same_origin_attachment(self, client: TestClient):
        layout = {"layout": {"type": "tab-layout", "tabs": []}, "panels": {}}

        response = client.post("/api/v1/perspective/download-layout", data={"layout": json.dumps(layout)})

        assert response.status_code == 200
        assert response.json() == layout
        assert response.headers["content-disposition"] == 'attachment; filename="layout.json"'
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"

    def test_layout_download_rejects_invalid_and_oversized_content(self, client: TestClient):
        invalid = client.post("/api/v1/perspective/download-layout", data={"layout": "1"})
        oversized = client.post(
            "/api/v1/perspective/download-layout",
            content=b"x",
            headers={"content-length": str(16 * 1024 * 1024 + 1)},
        )

        assert invalid.status_code == 400
        assert oversized.status_code == 413


class TestSharedLayouts:
    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[ExampleModule(), MountPerspectiveTables(share_layouts=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_shared_layout_round_trips_by_id(self, client: TestClient):
        layout = {"layout": {"type": "tab-layout", "tabs": ["example"]}, "panels": {"example": {"table": "example"}}}

        first = client.post("/api/v1/perspective/shared-layouts", json=layout)
        again = client.post("/api/v1/perspective/shared-layouts", json={"panels": layout["panels"], "layout": layout["layout"]})

        assert first.status_code == 200
        assert first.json() == again.json()
        assert client.get(f"/api/v1/perspective/shared-layouts/{first.json()['id']}").json() == layout

    def test_shared_layout_rejects_invalid_oversized_and_unknown(self, client: TestClient):
        assert client.post("/api/v1/perspective/shared-layouts", json=[1]).status_code == 400
        assert client.post("/api/v1/perspective/shared-layouts", content=b"{").status_code == 400
        oversized = client.post("/api/v1/perspective/shared-layouts", content=b"x", headers={"content-length": str(1024 * 1024 + 1)})
        assert oversized.status_code == 413
        assert client.get("/api/v1/perspective/shared-layouts/missing").status_code == 404

    def test_shared_layouts_are_bounded(self, gateway, client: TestClient, monkeypatch):
        from csp_gateway.server.modules.web import perspective

        monkeypatch.setattr(perspective, "_MAX_SHARED_LAYOUTS", 2)
        ids = [client.post("/api/v1/perspective/shared-layouts", json={"layout": {"n": n}, "panels": {}}).json()["id"] for n in range(3)]

        assert client.get(f"/api/v1/perspective/shared-layouts/{ids[0]}").status_code == 404
        assert client.get(f"/api/v1/perspective/shared-layouts/{ids[2]}").status_code == 200

    def test_page_restores_the_layout_named_in_the_url(self, client: TestClient):
        page = client.get("/").text
        assert 'new URLSearchParams(location.search).get("layout")' in page
        assert "/api/v1/perspective/shared-layouts" in page
        assert '"shared_layout_id": "layout"' in page
        tree = client.get("/tree.json").text
        # The workspace still reads its data off the Perspective websocket, not the layout store.
        assert '"ws_url": {"expr": "lit", "value": "/api/v1/perspective"}' in tree
        assert "Share layout link" in tree
        assert '"handler": "gateway-copy-link"' in tree

    def test_choosing_a_layout_drops_the_shared_id(self):
        change = _bare_ui().layout_selector({}).to_node()["events"]["change"]
        cleared = [a for a in change["actions"] if a.get("field") == "shared_layout_id"]
        assert cleared and cleared[0]["value"] == {"expr": "lit", "value": ""}

    def test_sharing_is_off_by_default(self, free_port):
        gateway = Gateway(
            modules=[ExampleModule(), MountPerspectiveTables()],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            client = TestClient(gateway.web_app.get_fastapi())
            assert client.post("/api/v1/perspective/shared-layouts", json={"layout": {}, "panels": {}}).status_code in (404, 405)
            assert "Share layout link" not in client.get("/tree.json").text
            assert "shared_layout" not in client.get("/").text
        finally:
            gateway.stop()


class TestMainTabs:
    """The main window's tab layout: workspace + on-demand closeable tabs (graph, send)."""

    def test_registered_frame_dimensions_are_rendered(self):
        from spaday import element

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        dimensions = {
            "min_width": "26rem",
            "preferred_width": "32rem",
            "max_width": "40rem",
            "min_height": "12rem",
            "preferred_height": "24rem",
            "max_height": "80%",
        }
        ui.add_tab("editor", "Editor", element("div"), **dimensions)
        ui.add_tab("plain", "Plain", element("div"))

        tree = ui._main_content(element("div"), [], [], False, "").to_node()
        frames = {frame["props"]["name"]["Str"]: frame for frame in tree["slots"]["default"]}

        for name, value in dimensions.items():
            assert frames["editor"]["props"][name.replace("_", "-")] == {"Str": value}
            assert name.replace("_", "-") not in frames["plain"]["props"]

    def test_tab_placement_is_available_before_activation(self):
        from spaday import element

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        ui.add_tab("editor", "Editor", element("div"), beside="anchor", side="right", stack_below=800)
        ui.add_tab("anchor", "Anchor", element("div"))

        tree = ui._main_content(element("div"), [], [], False, "").to_node()

        assert json.loads(tree["props"]["data-tab-placements"]["Str"]) == {"editor": {"beside": "anchor", "side": "right", "stackBelow": 800}}
        assert "regular-layout-select" in tree["events"]
        assert ui.tab_button("Editor", "editor").to_node()["events"]["click"]["actions"][0] == {"kind": "js", "handler": "gateway-open-tab"}

    @pytest.mark.parametrize(
        "options",
        [
            {"beside": "editor"},
            {"beside": ""},
            {"beside": "workspace", "side": "diagonal"},
            {"beside": "workspace", "stack_below": -1},
            {"beside": "workspace", "stack_below": float("nan")},
            {"beside": "workspace", "stack_below": True},
            {"stack_below": 800},
            {"side": "left"},
        ],
    )
    def test_invalid_tab_placement_is_rejected(self, options):
        from spaday import element

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        with pytest.raises(ValueError):
            ui.add_tab("editor", "Editor", element("div"), **options)

    def test_unknown_placement_anchor_is_rejected_when_building(self):
        from spaday import element

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        ui.add_tab("editor", "Editor", element("div"), beside="missing")
        with pytest.raises(ValueError, match="missing"):
            ui._main_content(element("div"), [], [], False, "")

    @pytest.mark.parametrize("width", [1440, 640])
    @pytest.mark.parametrize("source", ["url", "button", "invoke"])
    def test_placed_tabs_activate_after_placement_and_preserve_user_layout(self, width, source):
        from types import SimpleNamespace

        from spaday import element
        from spaday.actions import SetField
        from spaday.components.shell import Region

        from csp_gateway.server.web.app import GatewayWebApp

        playwright = pytest.importorskip("playwright.sync_api")
        web = GatewayWebApp(SimpleNamespace(modules=[]), None, GatewaySettings(UI=True, UI_PROVIDER="spaday", ROOT_PATH="/prefix"), ui=True)
        web.ui.add(Region.MAIN, element("p").text("Workspace"))
        web.ui.add_tab(
            "editor",
            "Editor",
            element("p").text("Editor content"),
            beside="workspace",
            side="right",
            stack_below=800,
            min_width="20rem",
            preferred_width="24rem",
            max_width="36rem",
            on_open=SetField("loaded", True),
        )
        web.ui.add(Region.HEADER_RIGHT, web.ui.tab_button("Editor", "editor"))
        web._finalize()
        client = TestClient(web.app)
        with playwright.sync_playwright() as runtime:
            browser = runtime.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": width, "height": 900})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.add_init_script("""
                window.editorActivations = [];
                document.addEventListener('gateway-tab-open', event => {
                    if (event.detail.tab === 'editor') {
                        const frame = event.target.querySelector('[name="editor"]');
                        editorActivations.push({layout: event.target.save(), width: frame.getBoundingClientRect().width});
                    }
                });
            """)

            def serve(route):
                response = client.get(route.request.url)
                route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

            page.route("http://csp-review.test/**", serve)
            try:
                page.goto("http://csp-review.test/prefix/" + ("?tab=editor" if source == "url" else ""))
                page.locator("#gateway-main-layout").wait_for(state="visible")
                if source == "button":
                    page.get_by_role("button", name="Editor", exact=True).click()
                elif source == "invoke":
                    page.locator("#gateway-main-layout").evaluate("layout => layout.openPanel('editor')")
                page.wait_for_function("editorActivations.length === 1")
                activation = page.evaluate("editorActivations[0]")
                assert activation["layout"]["orientation"] == ("horizontal" if width >= 800 else "vertical")
                assert activation["layout"]["children"][1]["tabs"] == ["editor"]
                assert activation["width"] >= 319

                saved = page.locator("#gateway-main-layout").evaluate("""async layout => {
                    await layout.restore({type:'split-layout', orientation:'horizontal', sizes:[0.4,0.6], children:[
                        {type:'tab-layout', tabs:['editor'], selected:0},
                        {type:'tab-layout', tabs:['workspace'], selected:0}
                    ]});
                    await layout.select('editor');
                    return layout.save();
                }""")
                page.get_by_role("button", name="Editor", exact=True).click()
                page.wait_for_function("editorActivations.length === 2")
                assert page.locator("#gateway-main-layout").evaluate("layout => layout.save()") == saved

                page.locator("#gateway-main-layout").evaluate("layout => layout.removePanel('editor')")
                page.wait_for_function("!document.querySelector('#gateway-main-layout').dataset.activeTab")
                page.get_by_role("button", name="Editor", exact=True).click()
                page.wait_for_function("editorActivations.length === 3")
                assert page.evaluate("editorActivations[2].layout.children[1].tabs") == ["editor"]
                assert errors == []
            finally:
                browser.close()

    def test_tab_buttons_do_not_depend_on_registration_order(self):
        from spaday import element
        from spaday.actions import SetField

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        before = ui.tab_button("Logs", "logs").to_node()
        ui.add_tab("logs", "Logs", element("div"), on_open=SetField("loaded", True))
        after = ui.tab_button("Logs", "logs").to_node()
        assert before["events"]["click"] == after["events"]["click"]

    def test_buttons_for_one_tab_keep_their_own_actions(self):
        from spaday.actions import SetField

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        first = ui.tab_button("First", "logs", action=SetField("choice", "first")).to_node()
        second = ui.tab_button("Second", "logs", action=SetField("choice", "second")).to_node()
        assert first["events"]["click"]["actions"][-1]["value"] == {"expr": "lit", "value": "first"}
        assert second["events"]["click"]["actions"][-1]["value"] == {"expr": "lit", "value": "second"}

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        from csp_gateway import MountChannelsGraph

        return Gateway(
            modules=[
                TwoSendModule(),
                MountRestRoutes(force_mount_all=True),
                MountSendForm(),
                MountChannelsGraph(),
            ],
            channels=TwoSendChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_main_region_is_a_tab_layout(self, client: TestClient):
        tree = json.loads(client.get("/tree.json").text)
        text = json.dumps(tree)
        # the workspace, the graph tab, and the send tab are frames of one regular-layout
        assert '"spaday-regular-layout"' in text
        assert '"workspace"' in text and '"channels-graph"' in text and '"send"' in text
        # the layout opens with just the workspace; other frames wait for their tab_button
        assert '{"Str": "tab-layout"}' in text
        assert text.count("regular-layout-frame") >= 3

    def test_tab_chrome_only_with_more_tabs(self, client: TestClient):
        tree = client.get("/tree.json").text
        # solo-mode class is computed from main_tabbed, synced from regular-layout-update
        assert "spa spa-solo" in tree
        assert "main_tabbed" in tree
        assert "regular-layout-update" in tree

    def test_legacy_graph_page_is_not_mounted(self, client: TestClient):
        # The graph has a tab of its own above, so the standalone Jinja page is left to the legacy
        # frontend. Its JSON endpoint is the data behind both and stays.
        assert client.get("/channels_graph").status_code == 404
        assert client.get("/api/v1/channels_graph").status_code == 200

    def test_graph_tab_renders_the_channels_graph(self, client: TestClient):
        tree = json.loads(client.get("/tree.json").text)
        text = json.dumps(tree)
        assert '"spaday-dagre"' in text
        # channels and modules become classed nodes with edges between them
        assert "gateway-channel" in text and "gateway-module" in text
        # classic dagre-d3 parity: diamond channels, classed setter/getter edges
        assert '"shape": {"Str": "diamond"}' in text
        assert "gateway-sets" in text and "gateway-gets" in text

    def test_main_layout_is_locked(self, client: TestClient):
        tree = client.get("/tree.json").text
        # tabs select and close but cannot be drag-rearranged
        assert '"locked": {"Bool": true}' in tree

    def test_workspace_tab_is_not_closeable(self, client: TestClient):
        tree = json.loads(client.get("/tree.json").text)

        def frames(node):
            if isinstance(node, dict):
                if node.get("tag") == "regular-layout-frame":
                    yield node
                for value in node.values():
                    yield from frames(value)
            elif isinstance(node, list):
                for value in node:
                    yield from frames(value)

        # nothing reopens a closed workspace, so its frame hides the close control;
        # reopenable tabs (graph, send) keep theirs
        by_name = {frame["props"]["name"]["Str"]: frame["props"] for frame in frames(tree)}
        assert "data-no-close" in by_name["workspace"]
        assert "data-no-close" not in by_name["channels-graph"]
        assert "data-no-close" not in by_name["send"]
        page = client.get("/").text
        assert "regular-layout-frame[data-no-close]::part(close) { display: none; }" in page

    def test_graph_edge_styles_match_the_classic_page(self, client: TestClient):
        page = client.get("/").text
        assert ".gateway-sets .spaday-dagre-edge-line { stroke: #f66;" in page
        assert "stroke-dasharray: 5 5" in page

    def test_plus_and_graph_buttons_open_tabs(self, client: TestClient):
        tree = client.get("/tree.json").text
        assert '"name": {"Str": "bars"}' in tree
        assert "\\u2630" not in tree
        assert '"data-tab": {"Str": "send"}' in tree
        assert '"data-tab": {"Str": "channels-graph"}' in tree
        # the bottom drawer is gone in the spaday provider (send lives in a tab now)
        assert "gateway-send" not in tree
        # each button invokes the layout engine's openPanel with its own data-tab
        assert (
            '"target": {"ref": "id", "id": "gateway-main-layout"}, "method": "openPanel", '
            '"args": [{"expr": "event-prop", "path": "currentTarget.dataset.tab"}]'
        ) in tree

    def test_dagre_and_layout_packages_are_mounted(self, client: TestClient):
        page = client.get("/").text
        assert "/components/dagre/cdn/index.js" in page
        assert "/components/regular-layout/cdn/index.js" in page


class TestMainWithoutTabs:
    """With no registered tabs and no send panel, the main region stays the plain workspace."""

    @pytest.fixture(scope="class")
    def gateway(self, free_port):
        return Gateway(
            modules=[ExampleModule(), MountRestRoutes(force_mount_all=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )

    @pytest.fixture(scope="class")
    def client(self, gateway):
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_plain_main_without_tabs(self, client: TestClient):
        tree = client.get("/tree.json").text
        assert "spaday-regular-layout" not in tree
        assert "spaday-dagre" not in tree


class NamedPanelsModule(ExampleModule):
    """Adds two named main panels, and the workspace when asked, the way any module adds to the main region."""

    workspace: bool = False

    def ui(self, app) -> None:
        from spaday import element
        from spaday.components.shell import Region

        if self.workspace:
            app.add(Region.MAIN, element("p").text("workspace content"))
        app.add(Region.MAIN, element("p").text("first content"), name="first", label="First")
        app.add(Region.MAIN, element("p").text("second content"), name="second", label="Second")


def _main_layout(tree):
    """The main regular-layout node and its frames by name."""
    if isinstance(tree, dict):
        if tree.get("props", {}).get("id") == {"Str": "gateway-main-layout"}:
            return tree, {frame["props"]["name"]["Str"]: frame["props"] for frame in tree["slots"]["default"]}
        children = tree.values()
    elif isinstance(tree, list):
        children = tree
    else:
        return None
    for child in children:
        found = _main_layout(child)
        if found:
            return found
    return None


class TestNamedMainPanels:
    """Named main-region contributions are frames of the main layout, open from the start."""

    @pytest.fixture(params=[False, True], ids=["alone", "with-workspace"])
    def client(self, request, free_port):
        gateway = Gateway(
            modules=[NamedPanelsModule(workspace=request.param), MountRestRoutes(force_mount_all=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday"),
        )
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield request.param, TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_named_panels_open_in_the_main_layout(self, client):
        workspace, client = client
        tree = json.loads(client.get("/tree.json").text)
        layout, frames = _main_layout(tree)
        expected = ["workspace", "first", "second"] if workspace else ["first", "second"]
        assert list(frames) == expected
        assert layout["props"]["layout"] == {
            "Map": {"type": {"Str": "tab-layout"}, "tabs": {"List": [{"Str": name} for name in expected]}, "selected": {"Int": 0}}
        }
        assert layout["props"]["data-home-tab"] == {"Str": expected[0]}
        assert all("data-no-close" in props for props in frames.values())
        assert '--regular-layout-first--title: "First"' in layout["props"]["style"]["Str"]
        assert "No UI panels are configured." not in json.dumps(tree)


class TestMainPanelNames:
    def test_name_must_be_a_plain_identifier(self):
        from spaday import element
        from spaday.components.shell import Region

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        for name in ("", "two words", 'quote"'):
            with pytest.raises(ValueError, match="name"):
                ui.add(Region.MAIN, element("div"), name=name)

    def test_name_is_only_for_the_main_region(self):
        from spaday import element
        from spaday.components.shell import Region

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        with pytest.raises(ValueError, match="main region"):
            ui.add(Region.DRAWER_RIGHT, element("div"), name="panel")

    def test_names_are_unique_across_panels_and_tabs(self):
        from spaday import element
        from spaday.components.shell import Region

        ui = spaday_ui.GatewayUI(web_app=None, settings=GatewaySettings(PORT=0))
        ui.add(Region.MAIN, element("div"), name="panel")
        ui.add_tab("tab", "Tab", element("div"))
        for name in ("panel", "tab", "workspace", "send"):
            with pytest.raises(ValueError, match="already"):
                ui.add(Region.MAIN, element("div"), name=name)
        with pytest.raises(ValueError, match="already"):
            ui.add_tab("panel", "Panel", element("div"))


# A stand-in for a deployment's own element library: a real package, with a real asset to serve.
_EXTRA_PACKAGE = ComponentPackage(
    name="csp-gateway-test-extra",
    assets_dir=Path(__file__).with_name("spaday_test_assets"),
    assets=(("js", "extra.js"),),
)

_EXTRA_PACKAGE_PATH = f"{__name__}._EXTRA_PACKAGE"


def _extra_package_factory() -> ComponentPackage:
    return _EXTRA_PACKAGE


class TestComponentPackageReferences:
    """`Settings.UI_PACKAGES` accepts what a YAML config or a caller would plausibly write."""

    def test_a_registered_name_is_passed_through_untouched(self):
        # Entry-point names are spaday's own currency, so they must not be import-resolved.
        assert spaday_ui._resolve_component_package("webawesome") == "webawesome"

    def test_a_dotted_path_resolves_to_the_package_it_names(self):
        assert spaday_ui._resolve_component_package(_EXTRA_PACKAGE_PATH) is _EXTRA_PACKAGE

    def test_the_entry_point_colon_spelling_is_accepted(self):
        module, _, attr = _EXTRA_PACKAGE_PATH.rpartition(".")
        assert spaday_ui._resolve_component_package(f"{module}:{attr}") is _EXTRA_PACKAGE

    def test_a_callable_is_invoked_so_a_package_can_be_built_lazily(self):
        assert spaday_ui._resolve_component_package(f"{__name__}._extra_package_factory") is _EXTRA_PACKAGE

    def test_an_instance_is_passed_through(self):
        assert spaday_ui._resolve_component_package(_EXTRA_PACKAGE) is _EXTRA_PACKAGE

    @pytest.mark.parametrize("value", ["", "   ", None, 123])
    def test_a_value_that_is_not_a_reference_is_rejected(self, value):
        with pytest.raises(TypeError):
            spaday_ui._resolve_component_package(value)

    def test_a_path_that_does_not_import_raises_rather_than_being_read_as_a_name(self):
        # The dangerous failure is the quiet one: treating a typo'd path as an entry-point name
        # would render the elements inert instead of reporting anything.
        with pytest.raises(ValueError, match="Could not import"):
            spaday_ui._resolve_component_package("csp_gateway.not_a_real_module.package")

    def test_a_path_to_something_that_is_not_a_package_is_rejected(self):
        with pytest.raises(TypeError, match="not a ComponentPackage"):
            spaday_ui._resolve_component_package(f"{__name__}._EXTRA_PACKAGE_PATH")


class TestConfiguredComponentPackages:
    """Extra packages reach the page, from settings and from a module's `ui()` hook alike."""

    @staticmethod
    def _ui(**settings_kwargs) -> spaday_ui.GatewayUI:
        settings = GatewaySettings(PORT=0, UI_PROVIDER="spaday", **settings_kwargs)
        return spaday_ui.GatewayUI(web_app=None, settings=settings)

    def test_the_builtin_packages_are_always_loaded(self):
        assert self._ui()._page_packages() == list(spaday_ui._BUILTIN_COMPONENT_PACKAGES)

    def test_a_configured_package_is_added_after_the_builtin_ones(self):
        packages = self._ui(UI_PACKAGES=[_EXTRA_PACKAGE_PATH])._page_packages()

        assert packages[: len(spaday_ui._BUILTIN_COMPONENT_PACKAGES)] == list(spaday_ui._BUILTIN_COMPONENT_PACKAGES)
        assert packages[-1] is _EXTRA_PACKAGE

    def test_a_module_can_contribute_a_package(self):
        ui = self._ui()
        ui.package(_EXTRA_PACKAGE)

        assert ui._page_packages()[-1] is _EXTRA_PACKAGE

    def test_the_same_package_is_only_loaded_once(self):
        # Two registrations of one element throws, so a package named twice -- by settings and by a
        # module, say -- has to collapse to one.
        ui = self._ui(UI_PACKAGES=[_EXTRA_PACKAGE_PATH, "webawesome"])
        ui.package(_EXTRA_PACKAGE)
        packages = ui._page_packages()

        assert [p for p in packages if p is _EXTRA_PACKAGE] == [_EXTRA_PACKAGE]
        assert packages.count("webawesome") == 1

    def test_a_bad_reference_fails_at_build_rather_than_serving_a_broken_page(self):
        with pytest.raises(ValueError, match="Could not import"):
            self._ui(UI_PACKAGES=["csp_gateway.not_a_real_module.package"])._page_packages()


class TestConfiguredPackagesAreServed:
    """The configured package's assets are actually served to the browser."""

    @pytest.fixture(scope="class")
    def client(self, free_port):
        gateway = Gateway(
            modules=[ExampleModule(), MountRestRoutes(force_mount_all=True)],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday", UI_PACKAGES=[_EXTRA_PACKAGE_PATH]),
        )
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            yield TestClient(gateway.web_app.get_fastapi())
        finally:
            gateway.stop()

    def test_the_page_loads_the_configured_package(self, client: TestClient):
        assert f"/components/{_EXTRA_PACKAGE.name}/extra.js" in client.get("/").text

    def test_the_configured_package_assets_are_fetchable(self, client: TestClient):
        assert client.get(f"/components/{_EXTRA_PACKAGE.name}/extra.js").status_code == 200

    def test_the_builtin_packages_still_load(self, client: TestClient):
        page = client.get("/").text

        assert "/components/webawesome/" in page
        assert "/components/perspective/" in page

    @pytest.mark.parametrize("path", [f"/components/{_EXTRA_PACKAGE.name}/extra.js", "/js/cdn/index.js"])
    def test_assets_are_revalidated_before_reuse(self, client: TestClient, path):
        # A package upgraded in place keeps its asset paths, so a browser must check its copy first
        response = client.get(path)
        assert response.headers["cache-control"] == "no-cache"

        unchanged = client.get(path, headers={"if-none-match": response.headers["etag"]})
        assert unchanged.status_code == 304


class SessionWatchingModule(ExampleModule):
    """Registers a result field of its own, as a module with its own API calls does."""

    def ui(self, app) -> None:
        app.watch_session("module_result")


class TestSessionEndedNotice:
    """One header notice, on every tab, when a request is refused because the session has ended."""

    @staticmethod
    def _tree(free_port, *modules, **settings) -> str:
        gateway = Gateway(
            modules=[SessionWatchingModule(), MountRestRoutes(force_mount_all=True), *modules],
            channels=ExampleChannels(),
            settings=GatewaySettings(PORT=free_port, UI_PROVIDER="spaday", **settings),
        )
        gateway.start(rest=True, ui=True, _in_test=True)
        try:
            return TestClient(gateway.web_app.get_fastapi()).get("/tree.json?token=alice_key").text
        finally:
            gateway.stop()

    def test_notice_watches_gateway_and_module_results(self, free_port):
        tree = self._tree(free_port, MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_by_user))
        assert "Your session has ended." in tree and "Sign in again" in tree
        for result in ("action_result", "send_result", "share_layout_result", "module_result"):
            assert f"{result}.status" in tree and f"{result}.body.detail" in tree
        # The middleware's refusal detail, so a 403 for a missing permission does not count
        assert '"unauthorized"' in tree
        assert "/login?next=%2F" in tree

    def test_no_notice_without_auth(self, free_port):
        assert "Your session has ended." not in self._tree(free_port)

    def test_notice_links_to_prefixed_login(self, free_port):
        tree = self._tree(free_port, MountExternalAPIKeyMiddleware(external_validator=mock_api_key_validator_by_user), ROOT_PATH="/gw")
        assert "/gw/login?next=%2Fgw%2F" in tree
