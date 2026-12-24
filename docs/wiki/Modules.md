## Table Of Contents

- [Table Of Contents](#table-of-contents)
- [AddChannelsToGraphOutput](#addchannelstographoutput)
  - [Configuration](#configuration)
- [Initialize](#initialize)
  - [Configuration](#configuration-1)
- [Logging](#logging)
  - [Configuration](#configuration-2)
  - [Early Configuration](#early-configuration)
- [Logfire](#logfire)
  - [Configuration](#configuration-3)
  - [Early Configuration](#early-configuration-1)
- [PublishLogfire](#publishlogfire)
  - [Configuration](#configuration-4)
- [LogChannels](#logchannels)
  - [Configuration](#configuration-5)
- [Mirror](#mirror)
  - [Configuration](#configuration-6)
- [MountAPIKeyMiddleware](#mountapikeymiddleware)
  - [Configuration](#configuration-7)
  - [Usage](#usage)
    - [Server](#server)
    - [API](#api)
    - [Client](#client)
- [MountExternalAPIKeyMiddleware](#mountexternalapikeymiddleware)
  - [Configuration](#configuration-8)
  - [Usage](#usage-1)
    - [External Validator Function](#external-validator-function)
    - [Server](#server-1)
  - [Credential Sources](#credential-sources)
  - [Authentication Flow](#authentication-flow)
- [MountPrincipalMiddleware](#mountprincipalmiddleware)
  - [Principal Store](#principal-store)
  - [Credentials and Sessions](#credentials-and-sessions)
  - [Single Sign-On](#single-sign-on)
  - [Principal Identity](#principal-identity)
  - [Authorization](#authorization)
  - [Managing API Keys](#managing-api-keys)
- [AuthFilterMiddleware](#authfiltermiddleware)
  - [Multiple Authentication Middlewares](#multiple-authentication-middlewares)
  - [Configuration](#configuration-9)
  - [Usage](#usage-2)
    - [Example Scenario](#example-scenario)
    - [Server Configuration](#server-configuration)
  - [Multiple Filter Fields](#multiple-filter-fields)
  - [How It Works](#how-it-works)
  - [Per-Identity Cache for `/last` Endpoints](#per-identity-cache-for-last-endpoints)
  - [Send Validation](#send-validation)
  - [Next Filtering](#next-filtering)
- [MountOAuth2Middleware](#mountoauth2middleware)
  - [Configuration](#configuration-10)
  - [Attributes](#attributes)
  - [Example](#example)
  - [Credential Sources](#credential-sources-1)
- [MountSimpleAuthMiddleware](#mountsimpleauthmiddleware)
  - [Configuration](#configuration-11)
  - [Attributes](#attributes-1)
  - [Host/System Authentication](#hostsystem-authentication)
  - [Validator Function](#validator-function)
  - [Example](#example-1)
  - [Credential Sources](#credential-sources-2)
- [MountChannelsGraph](#mountchannelsgraph)
  - [Configuration](#configuration-12)
- [MountConfig](#mountconfig)
- [MountControls](#mountcontrols)
  - [Configuration](#configuration-13)
  - [Functionality](#functionality)
- [MountFieldRestRoutes](#mountfieldrestroutes)
  - [Configuration](#configuration-14)
- [MountOutputsFolder](#mountoutputsfolder)
  - [Configuration](#configuration-15)
- [MountPerspectiveTables](#mountperspectivetables)
  - [Configuration](#configuration-16)
- [MountRestRoutes](#mountrestroutes)
  - [Configuration](#configuration-17)
- [MountWebSocketRoutes](#mountwebsocketroutes)
  - [Configuration](#configuration-18)
- [PrintChannels](#printchannels)
  - [Configuration](#configuration-19)
- [PublishDatadog](#publishdatadog)
  - [Configuration](#configuration-20)
  - [PublishMetricsDatadog](#publishmetricsdatadog)
  - [PublishEventsDatadog](#publisheventsdatadog)
- [PublishOpsGenie](#publishopsgenie)
  - [Configuration](#configuration-21)
  - [PublishAlertsOpsGenie](#publishalertsopsgenie)
  - [PublishHeartbeatsOpsGenie](#publishheartbeatsopsgenie)
- [PublishSQLA](#publishsqla)
  - [Configuration](#configuration-22)
- [PublishSymphony](#publishsymphony)
  - [Configuration](#configuration-23)
- [ReplayEngineJSON](#replayenginejson)
  - [Configuration](#configuration-24)
- [ReplayEngineKafka](#replayenginekafka)
  - [Configuration](#configuration-25)

## AddChannelsToGraphOutput

`AddChannelsToGraphOutput` is a utility `GatewayModule` that adds selected channels to the CSP graph output, making them available after the graph run completes.

This is useful for debugging, testing, or collecting results from a Gateway run.

### Configuration

```yaml
modules:
  add_outputs:
    _target_: csp_gateway.AddChannelsToGraphOutput
    selection:
      include:
        - my_channel
        - other_channel
```

## Initialize

`Initialize` is a `GatewayModule` that initializes channels with static values at startup. This is useful for setting default values or configuration that should be available immediately when the graph starts.

### Configuration

```yaml
modules:
  initialize:
    _target_: csp_gateway.Initialize
    values:
      my_channel:
        field1: value1
        field2: value2
```

## Logging

`Logging` is a `GatewayModule` that configures Python's standard library logging. It provides:

- **Early Configuration**: Configures logging at module instantiation time (during hydra config loading), capturing logs from the entire application lifecycle
- **Console and File Handlers**: Flexible configuration of console and file logging outputs
- **Colored Output**: Optional colorlog integration for colored console output
- **Per-Logger Configuration**: Fine-grained control over individual logger levels

This module replaces the previous approach of configuring logging via hydra's `job_logging` configuration (custom.yaml), providing a more consistent pattern with other observability modules like `Logfire`.

### Configuration

```yaml
modules:
  logging:
    _target_: csp_gateway.server.modules.logging.Logging
    console_level: INFO
    file_level: DEBUG
    root_level: DEBUG
    console_formatter: colorlog  # 'simple', 'colorlog', or 'whenAndWhere'
    file_formatter: whenAndWhere
    log_file: null  # Or explicit path like "/tmp/app.log"
    use_hydra_output_dir: true  # Log to hydra output directory
    use_colors: true
    logger_levels:
      uvicorn.error: CRITICAL
```

Configuration options:

- **console_level** (`int | str = logging.INFO`): Log level for console output
- **file_level** (`int | str = logging.DEBUG`): Log level for file output
- **root_level** (`int | str = logging.DEBUG`): Root logger level
- **console_formatter** (`str = "colorlog"`): Formatter for console output (`simple`, `colorlog`, `whenAndWhere`)
- **file_formatter** (`str = "whenAndWhere"`): Formatter for file output
- **log_file** (`Optional[str] = None`): Explicit path to log file
- **use_hydra_output_dir** (`bool = True`): If True and log_file is None, log to hydra's output directory
- **use_colors** (`bool = True`): Whether to use colorlog for colored console output
- **logger_levels** (`Dict[str, int | str]`): Per-logger level configuration

### Early Configuration

The `Logging` module automatically configures logging during its instantiation, which happens when hydra loads the configuration. This ensures logging is configured before the CSP graph is built.

For even earlier configuration (before hydra runs), you can use the helper function:

```python
from csp_gateway.server.modules.logging.stdlib import configure_stdlib_logging

# Call before hydra.main()
configure_stdlib_logging(
    console_level="INFO",
    log_file="/tmp/app.log",
    logger_levels={"uvicorn.error": "CRITICAL"},
)

# Then run your application
from csp_gateway.server.cli import main
main()
```

## Logfire

`Logfire` is a `GatewayModule` that integrates [Pydantic Logfire](https://logfire.pydantic.dev/) observability into your Gateway. It provides:

- **Early Configuration**: Configures Logfire at module instantiation time (during hydra config loading), capturing logs from the entire application lifecycle
- **Python Logging Integration**: Captures standard library `logging` calls and sends them to Logfire
- **FastAPI Instrumentation**: Automatically instruments FastAPI endpoints for request/response tracing
- **Pydantic Instrumentation**: Optional instrumentation for Pydantic model validation

### Configuration

```yaml
modules:
  logfire:
    _target_: csp_gateway.server.modules.logging.Logfire
    token: ${oc.env:LOGFIRE_TOKEN,null}  # Or set LOGFIRE_TOKEN env var
    service_name: my-gateway
    instrument_fastapi: true
    instrument_pydantic: false
    capture_logging: true
    log_level: 20  # logging.INFO
    send_to_logfire: true  # Set false for local dev without token
    console: null  # Or false to disable, or dict for options
```

Additional configuration options:

- **token** (`Optional[str]`): Logfire API token. Uses `LOGFIRE_TOKEN` env var if not set
- **service_name** (`str = "csp-gateway"`): Service name for Logfire traces
- **instrument_fastapi** (`bool = True`): Instrument FastAPI endpoints
- **instrument_pydantic** (`bool = False`): Instrument Pydantic validation
- **capture_logging** (`bool = True`): Capture Python logging to Logfire
- **log_level** (`int = logging.INFO`): Minimum log level to capture
- **send_to_logfire** (`Optional[bool]`): Whether to send to Logfire backend
- **console** (`Optional[bool | Dict]`): Console output configuration

### Early Configuration

The `Logfire` module automatically configures Logfire during its instantiation, which happens when hydra loads the configuration. This means logging is captured before the CSP graph is built.

For even earlier configuration (before hydra runs), you can use the helper function:

```python
from csp_gateway.server.modules.logging.logfire import configure_logfire_early

# Call before hydra.main()
configure_logfire_early(token="your-token", service_name="my-app")

# Then run your application
from csp_gateway.server.cli import main
main()
```

## PublishLogfire

`PublishLogfire` is a `GatewayModule` that logs CSP channel data to Logfire. Similar to `LogChannels`, but with rich Logfire integration including structured attributes and optional span tracing.

### Configuration

```yaml
modules:
  logfire_channels:
    _target_: csp_gateway.server.modules.logging.PublishLogfire
    selection:
      include:
        - prices
        - orders
    log_states: false
    log_level: 20  # logging.INFO
    service_name: channel-logger  # Optional override
    include_metadata: true
    use_spans: false  # Set true for span-based tracing
```

Configuration options:

- **selection** (`ChannelSelection`): Which channels to log
- **log_states** (`bool = False`): Whether to log state channels (`s_*`)
- **log_level** (`int = logging.INFO`): Log level for channel data
- **service_name** (`Optional[str]`): Override service name for these logs
- **include_metadata** (`bool = True`): Include CSP timestamps in logs
- **use_spans** (`bool = False`): Use Logfire spans instead of logs

## LogChannels

`LogChannels` is a simple `GatewayModule` to log channel ticks to a logger.

### Configuration

```yaml
log_channels:
  _target_: csp_gateway.LogChannels
  selection:
    include:
      - channel_one
      - channel_two
  log_states: false
  log_level: DEBUG
  log_name: MyCoolLogger
```

> [!TIP]
>
> You can instantiate multiple different instances.

## Mirror

`Mirror` is a `GatewayModule` that copies (mirrors) data from one channel to another. This is useful for creating derived channels or routing data between different parts of your application.

### Configuration

```yaml
modules:
  mirror:
    _target_: csp_gateway.Mirror
    source: source_channel
    target: target_channel
```

## MountAPIKeyMiddleware

`MountAPIKeyMiddleware` is a `GatewayModule` to add API Key based authentication to the `Gateway` REST API, Websocket API, and UI.

### Configuration

```yaml
modules:
  mount_api_key_middleware:
    _target_: csp_gateway.MountAPIKeyMiddleware
    api_key: ${oc.env:API_KEY,null}  # Or set API_KEY env var
    # Can also specify multiple API keys:
    # api_key:
    #   - key1
    #   - key2
    #   - key3
    api_key_timeout: 60:00:00 # Cookie timeout
    unauthorized_status_message: unauthorized
```

### Usage

#### Server

When you instantiate your `Gateway`, it will mount all modules. Mounting the API Key middleware ensures
that the rest api methods will require API key authentication.

You can configure a single API key or multiple valid API keys:

```python
# Single API key
MountAPIKeyMiddleware(api_key="my-secret-api-key")

# Multiple API keys
MountAPIKeyMiddleware(api_key=["key1", "key2", "key3"])
```

#### API

For REST and Websocket APIs, append the `token` query parameter for all requests to authenticate.

#### Client

When instantiating your Python client, pass in the same arguments as the server:

```python
config = GatewayClientConfig(
    host="localhost",
    port=8000,
    api_key="my-secret-api-key"
)
client = GatewayClient(config)
```

The client will automatically include the API Key on all requests.

## MountExternalAPIKeyMiddleware

`MountExternalAPIKeyMiddleware` is a `GatewayModule` that extends `MountAPIKeyMiddleware` to support API key validation against an external service. Instead of validating against a static list of keys, it invokes a user-provided function (specified via `ccflow.PyObjectPath`) to validate API keys and retrieve user identity information.

### Configuration

```yaml
modules:
  mount_external_api_key_middleware:
    _target_: csp_gateway.MountExternalAPIKeyMiddleware
    external_validator: "my_module.validators:validate_api_key"
    api_key_timeout: 12:00:00  # Cookie timeout
    unauthorized_status_message: unauthorized
```

### Usage

#### External Validator Function

The `external_validator` must point to a callable function that accepts three arguments:

- `api_key` (str): The API key provided by the user
- `settings` (GatewaySettings): The gateway settings object
- `module`: The gateway web app module

The function should return a dictionary containing user identity information if the key is valid, or `None` if the key is invalid.

```python
# my_module/validators.py
def validate_api_key(api_key: str, settings, module) -> dict | None:
    """Validate an API key against an external service.

    Args:
        api_key: The API key to validate
        settings: Gateway settings
        module: The gateway web app module

    Returns:
        A dictionary with user identity info if valid, None otherwise
    """
    # Call your external validation service
    response = my_auth_service.validate(api_key)
    if response.is_valid:
        return {
            "user": response.username,
            "role": response.role,
            "permissions": response.permissions,
        }
    return None
```

#### Server

When you instantiate your `Gateway`, the external validator will be called for each authentication attempt:

```python
from ccflow import PyObjectPath
from csp_gateway import Gateway, MountExternalAPIKeyMiddleware

MountExternalAPIKeyMiddleware(
    external_validator=PyObjectPath("my_module.validators:validate_api_key")
)
```

### Credential Sources

API keys can be provided via (in order of precedence):

1. **Cookie**: Session cookie set after initial login (default name: `token`)
1. **Query parameter**: `?token=your-api-key`
1. **Header**: `X-API-Key: your-api-key`

### Authentication Flow

When a valid API key is provided:

1. The external validator function is called with the API key
1. If the validator returns a dictionary (user identity), a UUID session token is generated
1. The user identity is stored in memory, keyed by the UUID
1. The UUID is set as a cookie for subsequent requests
1. On logout, the UUID is removed from the identity store

## MountPrincipalMiddleware

`MountPrincipalMiddleware` authenticates each request as a principal: a person or a service account
from a `PrincipalStore`. Each principal can hold any number of API keys, and the store keeps only a
SHA-256 hash of each key. Routes can read the principal from `request.state.principal` and its
identity dict from `request.state.identity`, which `AuthFilterMiddleware` and `Stage(owner=...)` use.

People can also sign in through an OIDC provider, which starts the same kind of session as an API
key login (see [Single Sign-On](#single-sign-on)).

### Principal Store

```yaml
modules:
  mount_principal_middleware:
    _target_: csp_gateway.MountPrincipalMiddleware
    api_key_timeout: 12:00:00  # Session lifetime
    store:
      _target_: csp_gateway.PrincipalStore
      path: /var/lib/my-gateway/principals.json  # Optional, for principals and keys added at runtime
      principals:
        - id: alice
          name: Alice
          groups: [ops]
          attributes:
            user: alice
        - id: deploy-bot
          kind: service
      api_keys:
        - principal_id: deploy-bot
          name: ci
          token: ${oc.env:DEPLOY_BOT_KEY}
```

Principals and keys listed in configuration cannot be removed, revoked, or rotated at runtime. A
`token` given in configuration is hashed when the store loads and is never written anywhere. Entries
added at runtime are kept in memory, and in the JSON file at `path` when it is set. The file holds
hashes only and is written with mode `0600`. Keys added at runtime can belong to principals from
configuration. A principal in the file whose id is already defined in configuration, or that lists an
OIDC subject already linked to another principal, is ignored with a warning, together with its keys.
Ignored entries are dropped from the file the next time the store writes it.

### Credentials and Sessions

A request authenticates with, in order of precedence:

1. **Cookie**: a session cookie (default name: `token`) set by `/auth/login` or by
   [single sign-on](#single-sign-on)
1. **Query parameter**: `?token=your-api-key`
1. **Header**: `token: your-api-key`

`GET /auth/login?token=your-api-key` creates a session and sets its id as the cookie. The session lasts
`api_key_timeout` and ends early if its key is revoked, expires, or its principal is removed. Keys
sent in the query string or a header do not create sessions. `GET /auth/logout` ends the session.

A browser that opens a page without a session is sent to `/login`, with the page it asked for in
`next`. Signing in, with a key or through single sign-on, returns it to that page. `next` must be a
path on the same site, starting with a single `/`; anything else returns to `/`. API requests without
a session get a JSON `403` instead.

### Single Sign-On

Set `oidc` to let people sign in with the deployment's OIDC provider:

```yaml
modules:
  mount_principal_middleware:
    _target_: csp_gateway.MountPrincipalMiddleware
    oidc:
      _target_: csp_gateway.OidcLogin
      issuer: https://auth.example.com
      client_id: my-gateway
      client_secret: ${oc.env:OIDC_CLIENT_SECRET}
      groups_claim: groups  # Optional
    store:
      _target_: csp_gateway.PrincipalStore
      principals:
        - id: alice
          oidc_subjects:
            - issuer: https://auth.example.com
              subject: 3f2b6c1e-9d8a-4e57-b0c1-2a7d5e6f8a90
```

The login page then shows a "Sign in with SSO" button, which goes to `/login/oidc`. The gateway uses
the authorization code flow with PKCE, and reads the user's claims from the provider's userinfo
endpoint. Register `/login/oidc/callback` as the redirect URI with the provider. Behind a proxy that
changes the scheme, host, or path, set `oidc.redirect_uri` to the external URL of that route.
Endpoints are read from the issuer's discovery document unless `authorize_url`, `token_url`, or
`userinfo_url` are set. `issuer` must match the `issuer` in that document exactly, including any
trailing slash; otherwise sign-in answers 503 and the gateway logs the mismatch.

A user signs in as the principal whose `oidc_subjects` lists the provider's `issuer` (the same string
as `oidc.issuer`) and the user's `sub` claim. Each subject can be linked to only one principal. When
an unlinked user signs in, the gateway logs the issuer and subject at INFO level and refuses the
sign-in, so an administrator can add the link. With `oidc.create_principals: true`, the gateway
creates a principal for the user instead, using the `oidc.id_claim` claim (default `sub`) as its id
and the `name` claim as its name. Choose a claim that the provider assigns and users cannot change,
since rules in `AuthFilterMiddleware` and `Stage(owner=...)` match on the id. If that id already
belongs to another principal, the sign-in is refused. Every signed-in principal can use the
gateway's routes, so turn this on only when everyone who can sign in to the provider should have
access, or restrict what principals can see with `AuthFilterMiddleware`. A removed principal is
created again the next time its user signs in.

A session started through single sign-on lasts `api_key_timeout`, and ends early when its subject is
no longer linked to a principal.

Set `login_redirect: oidc` to send browsers without a session straight to the provider instead of
the login page. `/login` still works for people who sign in with an API key and open it directly.

When `groups_claim` is set, the groups in that claim are added to the principal's `groups` for the
session. They are not written to the store.

### Principal Identity

`GET /auth/whoami` returns the caller's identity dict: the principal's `attributes`, plus `id`, `kind`,
`name`, and `groups`, which take precedence over attributes of the same name. It never includes keys
or hashes. Use `id` (or an attribute such as `user`) as the field for `AuthFilterMiddleware` and
`Stage(owner=...)`:

```python
orders: Annotated[ts[Order], Stage(owner="id")] = None
```

### Authorization

`authorizer` decides what each principal may do. The default `Authorizer` allows every request, so
adding the middleware changes nothing until you set your own. A subclass overrides one method:

```python
from csp_gateway import Authorizer, Decision


class DeskAuthorizer(Authorizer):
    def authorize(self, principal, verb, channel, item=None) -> Decision:
        if verb == "read" or "traders" in principal.groups:
            return Decision(allowed=True)
        return Decision(allowed=False, reason=f"{principal.id} may not {verb} {channel}")
```

Routes ask the authorizer with one of five verbs:

| Verb          | Asked by                                                                                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `read`        | `last`, `next`, `lookup`, `state`, static fields, listing and looking up staged contents, the staging panel, websocket subscriptions, and Perspective tables |
| `send`        | REST and websocket sends, and the `stats`, `shutdown`, `start`, and `stop` controls                                                                          |
| `stage`       | Adding to staging, and removing records the same principal staged                                                                                            |
| `approve`     | Releasing or rejecting staged records, and removing records other principals staged                                                                          |
| `approve_own` | Releasing or rejecting records the same principal staged, asked in addition to `approve`                                                                     |

`channel` is the channel's field name, whichever alias the route was called with. State routes ask
about the channel the state is built from, so a state alias needs no rule of its own; a state
registered with `set_state` on an edge that is not a channel is asked about by its own name. Dict-basket
keys are not passed, so a rule covers every key of a basket.

Sends, stage additions, and controls are asked about once per record, with `item` set to the
validated record, and nothing is sent or staged if any record is refused. Releases, rejections, and
removals from staging are asked about once per staged record, and nothing changes if any record is
refused. An empty request, or a release, rejection, or removal with no records, is asked about once
with `item=None`, and so are all other requests. A few requests can reach any channel, so they ask about the channel `"*"`: lookups
(`/lookup/...`), which find records by id across every channel of a type and across staging, and the
Perspective websocket, which serves every table.

If an authorizer never allows `approve_own`, a second principal must release or reject each staged
record, though the submitter can still remove it with `stage`. The default `Authorizer` allows
`approve_own`, along with every other verb. On a channel staged with `owner`, users other than admins
only see their own staging areas, so refusing `approve_own` there leaves releases to admins.

A refused REST request answers 403, with the decision's `reason` as `detail` for API clients. A
refused websocket subscription or send is logged and ignored, as other invalid websocket messages
are, and a refused Perspective connection is closed with code 1008. Websocket and Perspective
connections are checked when they subscribe or connect, so a change of policy applies to new
subscriptions. The staging panel shows each viewer only the channels it may read.

`authorize` runs for every checked request, on the server's event loop or a worker thread, so it
must be fast, must not block, and must be thread-safe. Releases, rejections, and removals call it
while holding the channel's staging lock, so it must not wait on staging or the graph. The heartbeat control and the routes that list channel names are not checked.

### Managing API Keys

The store's methods manage principals and keys at runtime:

```python
store = middleware.store
store.add_principal(Principal(id="alerts", kind="service"))
key, token = store.create_key("alerts", name="prod")  # token is returned only here
new_key, new_token = store.rotate_key(key.key_id)  # revokes the old key
store.revoke_key(new_key.key_id)
store.keys_for("alerts")  # every key, including revoked ones
```

Generated keys start with `cgw_`. `key_id` is a public identifier that is safe to show and log.
`rotate_key` refuses a key that is already revoked or expired. An `expires` time without a timezone
is read as UTC. If a change cannot be written to `path`, it is undone and the error is raised. The
exceptions are `revoke_key` and `remove_principal`, which stay in effect in memory.

## AuthFilterMiddleware

`AuthFilterMiddleware` is a `GatewayModule` that filters REST API and WebSocket responses based on the authenticated user's identity. When a struct has an attribute matching an identity field (e.g., "user"), only records where that attribute matches the authenticated user's value are returned.

This middleware is designed to work with any authentication middleware that implements the `IdentityAwareMiddlewareMixin` interface:

- `MountExternalAPIKeyMiddleware`
- `MountOAuth2Middleware`
- `MountPrincipalMiddleware`
- `MountSimpleAuthMiddleware`

### Multiple Authentication Middlewares

`AuthFilterMiddleware` supports multiple authentication middlewares. When configured, it will try each middleware in registration order until one returns a valid identity:

```python
gateway = Gateway(
    modules=[
        MountRestRoutes(force_mount_all=True),
        # Both auth middlewares implement IdentityAwareMiddlewareMixin
        MountExternalAPIKeyMiddleware(
            external_validator=PyObjectPath("my_module:validate_api_key")
        ),
        MountOAuth2Middleware(
            issuer="https://auth.example.com",
            client_id="my-client-id",
            client_secret="my-client-secret",
        ),
        AuthFilterMiddleware(
            filter_fields=["user"],
        ),
    ],
)
```

With this configuration, requests can authenticate via either API key or OAuth2 token.

### Configuration

```yaml
modules:
  auth_filter:
    _target_: csp_gateway.AuthFilterMiddleware
    filter_fields:
      - user  # Filter structs by "user" field
    cookie_name: token  # Should match auth middleware's api_key_name
```

### Usage

#### Example Scenario

Suppose you have a struct with a `user` field:

```python
class TradeData(GatewayStruct):
    user: str
    symbol: str
    price: float
```

And your external validator returns identity like:

```python
def validate_api_key(api_key: str, settings, module) -> dict | None:
    if api_key == "alice_key":
        return {"user": "alice", "role": "trader"}
    return None
```

When Alice authenticates with `alice_key`, the `AuthFilterMiddleware` will:

1. Extract her identity `{"user": "alice", ...}` from the auth middleware's store
1. Filter all REST responses to only include `TradeData` records where `user == "alice"`
1. Filter all WebSocket messages similarly

#### Server Configuration

```python
from ccflow import PyObjectPath
from csp_gateway import (
    Gateway,
    MountRestRoutes,
    MountExternalAPIKeyMiddleware,
    AuthFilterMiddleware,
)

gateway = Gateway(
    modules=[
        # ... your data modules ...
        MountRestRoutes(force_mount_all=True),
        MountExternalAPIKeyMiddleware(
            external_validator=PyObjectPath("my_module:validate_api_key")
        ),
        AuthFilterMiddleware(
            filter_fields=["user"],  # Filter on user field
            cookie_name="token",      # Match auth middleware
        ),
    ],
    # ...
)
```

### Multiple Filter Fields

You can specify multiple fields to filter on. All specified fields must match for a record to be included:

```yaml
modules:
  auth_filter:
    _target_: csp_gateway.AuthFilterMiddleware
    filter_fields:
      - user
      - tenant
```

With this configuration, if identity is `{"user": "alice", "tenant": "acme"}`, only records where both `user == "alice"` AND `tenant == "acme"` will be returned.

### How It Works

1. **REST Responses**: The middleware installs a Starlette middleware that intercepts JSON responses, parses them, filters records based on identity, and returns filtered results.

1. **WebSocket Responses**: The middleware integrates with `MountWebSocketRoutes` to filter messages before they are sent to clients.

1. **Identity Extraction**: Identity is retrieved via the `IdentityAwareMiddlewareMixin` interface. Each auth middleware implements async `get_identity_from_credentials()` which extracts credentials from cookies, headers, or query params and returns the user identity. This supports both local identity stores and external validation services.

### Per-Identity Cache for `/last` Endpoints

By default, `/last` returns the most recent record on a channel, then filters it. This can result in empty responses if the last record doesn't match the user's identity.

For channels where you need per-identity "last" values, use `identity_cache_channels`:

```yaml
modules:
  auth_filter:
    _target_: csp_gateway.AuthFilterMiddleware
    filter_fields:
      - user
    identity_cache_channels:
      include:
        - user_data
        - trades
```

When enabled, the middleware:

1. Subscribes to the specified channels via CSP
1. Maintains a per-identity cache: `{channel: {identity_value: last_record}}`
1. Intercepts `/last` requests for cached channels and serves from cache

This ensures Alice always gets her most recent `user_data` record, even if Bob's record arrived more recently.

```python
AuthFilterMiddleware(
    filter_fields=["user"],
    identity_cache_channels=ChannelSelection(include=["user_data", "trades"]),
)
```

### Send Validation

For channels where you want to ensure users can only send data with their own identity, use `send_validation_channels`:

```yaml
modules:
  auth_filter:
    _target_: csp_gateway.AuthFilterMiddleware
    filter_fields:
      - user
    send_validation_channels:
      include:
        - user_data
```

When enabled for a channel, the middleware validates that the identity field in the POST body matches the authenticated user. If Alice tries to send data with `user: "bob"`, the request is rejected with a 403 Forbidden response.

```python
AuthFilterMiddleware(
    filter_fields=["user"],
    send_validation_channels=ChannelSelection(include=["user_data"]),
)
```

### Next Filtering

For channels where you want `/next` to wait for a matching record (rather than just filtering), use `next_filter_channels`:

```yaml
modules:
  auth_filter:
    _target_: csp_gateway.AuthFilterMiddleware
    filter_fields:
      - user
    next_filter_channels:
      include:
        - user_events
    next_filter_timeout: 30.0  # Timeout in seconds
```

When enabled, `/next` requests will loop internally until a record matching the user's identity arrives, or until the timeout is reached (returning 408 Request Timeout).

```python
AuthFilterMiddleware(
    filter_fields=["user"],
    next_filter_channels=ChannelSelection(include=["user_events"]),
    next_filter_timeout=30.0,  # Default is 30 seconds
)
```

## MountOAuth2Middleware

`MountOAuth2Middleware` provides OAuth2/OIDC authentication for the Gateway REST API, WebSocket API, and UI. It supports authorization code flow with OIDC discovery and token introspection/validation.

### Configuration

```yaml
modules:
  oauth:
    _target_: csp_gateway.MountOAuth2Middleware
    issuer: "https://auth.example.com"
    client_id: "my-client-id"
    client_secret: "my-client-secret"
    scopes:
      - openid
      - profile
      - email
```

### Attributes

| Attribute           | Type        | Description                                                 |
| ------------------- | ----------- | ----------------------------------------------------------- |
| `issuer`            | `str`       | The OAuth2/OIDC issuer URL (e.g., https://auth.example.com) |
| `client_id`         | `str`       | OAuth2 client identifier                                    |
| `client_secret`     | `str`       | OAuth2 client secret (required for confidential clients)    |
| `scopes`            | `List[str]` | OAuth2 scopes to request (default: openid, profile, email)  |
| `token_url`         | `str`       | Token endpoint URL (auto-discovered from issuer if not set) |
| `authorize_url`     | `str`       | Authorization endpoint URL (auto-discovered if not set)     |
| `userinfo_url`      | `str`       | Userinfo endpoint URL (auto-discovered if not set)          |
| `introspection_url` | `str`       | Token introspection endpoint (optional)                     |
| `audience`          | `str`       | Expected audience claim for JWT validation                  |
| `verify_ssl`        | `bool`      | Whether to verify SSL certificates (default: True)          |

### Example

```python
from csp_gateway import Gateway, MountRestRoutes, MountOAuth2Middleware

gateway = Gateway(
    modules=[
        MountRestRoutes(),
        MountOAuth2Middleware(
            issuer="https://auth.example.com",
            client_id="my-client-id",
            client_secret="my-client-secret",
        ),
    ],
    # ...
)
```

### Credential Sources

OAuth2 tokens can be provided via:

1. **Cookie**: Session cookie set after authorization code flow (default name: `token`)
1. **Authorization header**: `Authorization: Bearer <access_token>`

When using Bearer token authentication, the middleware validates the token against the introspection or userinfo endpoint and returns the user identity.

## MountSimpleAuthMiddleware

`MountSimpleAuthMiddleware` provides simple username/password or custom credential-based authentication using an external validation function. It supports both HTTP Basic Auth and form-based login.

### Configuration

```yaml
modules:
  simple_auth:
    _target_: csp_gateway.MountSimpleAuthMiddleware
    external_validator: "myapp.auth:my_validator"
    enable_basic_auth: true
    enable_form_login: true
```

### Attributes

| Attribute            | Type           | Description                                          |
| -------------------- | -------------- | ---------------------------------------------------- |
| `external_validator` | `PyObjectPath` | Path to external validation function                 |
| `use_host_auth`      | `bool`         | Use host/system authentication (default: False)      |
| `domain`             | `str`          | Cookie domain for session cookies                    |
| `cookie_name`        | `str`          | Cookie name for session storage (default: "session") |
| `session_timeout`    | `timedelta`    | Session timeout duration (default: 12 hours)         |
| `enable_basic_auth`  | `bool`         | Whether to enable HTTP Basic Auth (default: True)    |
| `enable_form_login`  | `bool`         | Whether to enable form-based login (default: True)   |

> **Note:** At least one of `external_validator` or `use_host_auth` must be configured.

### Host/System Authentication

For system user authentication, enable `use_host_auth`:

```yaml
modules:
  simple_auth:
    _target_: csp_gateway.MountSimpleAuthMiddleware
    use_host_auth: true
```

This allows users to authenticate with their system username and password. The authentication method is platform-specific:

**Unix/Linux/macOS (PAM)**

Requires `pamela` or `python-pam` package:

```bash
pip install pamela  # or: pip install python-pam
```

The identity dict includes Unix user information:

```python
{
    "user": "alice",
    "uid": 1001,
    "gid": 1001,
    "home": "/home/alice",
    "shell": "/bin/bash",
    "gecos": "Alice Smith",
}
```

**Windows**

Requires `pywin32` package:

```bash
pip install pywin32
```

The identity dict includes Windows user information:

```python
{
    "user": "alice",
    "full_name": "Alice Smith",
    "home": "C:\\Users\\alice",
    "comment": "",
}
```

> **Note:** Host authentication requires appropriate system permissions. The process running the gateway must have access to authenticate users.

### Validator Function

The external validator function should have the following signature:

```python
def my_validator(username: str, password: str, settings: GatewaySettings, module) -> dict | None:
    """Validate credentials and return identity dict or None."""
    if username == "admin" and password == "secret":
        return {"user": username, "role": "admin"}
    return None
```

### Example

```python
from ccflow import PyObjectPath
from csp_gateway import Gateway, MountRestRoutes, MountSimpleAuthMiddleware

gateway = Gateway(
    modules=[
        MountRestRoutes(),
        MountSimpleAuthMiddleware(
            external_validator=PyObjectPath("myapp.auth:my_validator"),
        ),
    ],
    # ...
)
```

### Credential Sources

Credentials can be provided via:

1. **Cookie**: Session cookie set after form login (default name: `session`)
1. **HTTP Basic Auth header**: `Authorization: Basic <base64(username:password)>`
1. **Form POST**: Submit credentials to the login endpoint

When using Basic Auth, the middleware decodes the credentials and validates them against the external validator on each request.

## MountChannelsGraph

`MountChannelsGraph` adds a small UI for visualizing your `csp-gateway` graph, available by default at `/channels_graph`.

### Configuration

```yaml
modules:
  mount_channels_graph:
    _target_: csp_gateway.MountChannelsGraph
```

## MountConfig

`MountConfig` adds a read-only **Config** tab to the spaday UI, opened from the right drawer.
It displays the resolved application config loaded by the CLI, `load_config()`, or `load_gateway()` as an expandable tree.
Objects and lists show child counts; strings, numbers, booleans, and null retain their types.
Values under keys containing `password`, `passwd`, `secret`, `token`, `api_key` (including `apiKey` and `api-key`), or `credential` are redacted.
Each gateway retains its own snapshot, including Hydra overrides and resolved interpolations.
Gateways constructed directly in Python display an unavailable message.
The tab uses the UI's existing authentication and is included in the demo and omnibus configurations.

```yaml
modules:
  mount_config:
    _target_: csp_gateway.MountConfig

gateway:
  modules:
    - /modules/mount_config
```

## MountControls

`MountControls` adds additional REST utilities for various application-oriented functionality.

### Configuration

```yaml
modules:
  mount_controls:
    _target_: csp_gateway.MountControls
    mount_shutdown: True
    mount_start: True
    mount_stop: True
```

### Functionality

This adds an additional top-level REST API group `controls`. By default, it contains 5 subroutes:

- `heartbeat`: check if the `csp` graph is still alive and running. While it is not, returns `503` with `status` `waiting` (deferred, not started yet) or `stopped`
- `stats`: collect some host information including cpu usage, memory usage, csp time, wall time, active threads, username, etc
- `shutdown`: initiate a shutdown of the running server, used in the [_"Big Red Button"_](UI#Settings)
- `start`: run a deferred graph now (see [Deferring the graph](Configuration#deferring-the-graph)); `409` if it is not waiting to start
- `stop`: stop the `csp` graph, or cancel a deferred graph that has not started; `409` if it is not running. A stopped graph cannot be restarted.

The `mount_heartbeat`, `mount_stats`, `mount_shutdown`, `mount_start`, and `mount_stop` flags (all `True` by default) turn each subroute on or off.
In the UI, `start` and `stop` are buttons in the settings drawer, disabled according to the `heartbeat` status, which is refreshed whenever the drawer opens. Without `mount_heartbeat` they are always enabled.

## MountFieldRestRoutes

`MountFieldRestRoutes` adds REST API endpoints for individual fields within channels. This provides fine-grained access to specific data points.

### Configuration

```yaml
modules:
  mount_field_rest_routes:
    _target_: csp_gateway.MountFieldRestRoutes
    selection:
      include:
        - my_channel
```

## MountOutputsFolder

`MountOutputsFolder` adds a small UI for visualizing your log outputs and your hydra configuration graph, available by default at `/outputs`.

### Configuration

```yaml
modules:
  mount_outputs:
    _target_: csp_gateway.MountOutputsFolder
```

## MountPerspectiveTables

`MountPerspectiveTables` enables Perspective in the [UI](UI).

### Configuration

```yaml
modules:
  mount_perspective_tables:
    _target_: csp_gateway.MountPerspectiveTables
    layouts:
      Server Defined Layout: "<a custom layout JSON>"
    update_interval: 00:00:02
```

Additional configuration is available:

- **limits** (`Dict[str, int] = {}`): configuration of Perspective table limits
- **indexes** (`Dict[str, str | List[str]] = {}`): configuration of Perspective table indexes. A list of fields makes a composite index, which keys rows by every field together. A record updates the row with its index: fields it leaves unset keep the row's values, and a field set to `None` clears it. Each batch of updates is sent with the fields its first record sets, so records that tick within one `update_interval` should set the same fields: a field only a later record sets is dropped, with a warning logged the first time, and one a later record leaves unset is cleared. The unset fields of a nested struct are cleared too.
- **null_unset_fields** (`bool = False`): write the fields a record leaves unset to an indexed table as null, rather than leaving them out of the update
- **update_interval** (`timedelta = Field(default=timedelta(seconds=2)`): default perspective table update interval
- **default_index** (`Optional[str]`): default index on all perspective tables, e.g. `id`
- **perspective_field** (`str`): Optional field to allow a `perspective.Server` to be mounted on a `GatewayChannels` instance, to allow `GatewayModules` to interact with Perspective independent of this module

### Pydantic serializers are slow

Perspective shows what a struct's pydantic serializers return, as the REST API does, but a serializer makes a struct type slower to feed to Perspective. How much slower depends on where the serializer is:

| Struct type                                                            | Encoding 10,000 records |
| ---------------------------------------------------------------------- | ----------------------- |
| No serializer of its own                                               | about 6 ms              |
| A serializer on a plain field (`@field_serializer`, `PlainSerializer`) | about 14 ms             |
| A JSON-only serializer on a plain field (`when_used="json"`)           | about 32 ms             |
| A serializer on the model, or on a struct, enum or dict field          | about 26 ms             |

- **No serializer**: columns are built straight from the records' attributes.
- **A serializer on a plain field**: only that column goes through pydantic, in one call for the batch. A plain field is a number, string, boolean, date or time, a list of them, or a dict of them.
- **A JSON-only serializer on a plain field**: every record is dumped in JSON mode for the fields the serializer applies to.
- **A serializer anywhere else**: every record is dumped with `model_dump()` first, which makes a dict per record. A struct type that holds one of these, as a field or in a list, is read the same way.

The serializer `GatewayStruct` comes with does not count, nor does an enum type's own JSON-only serializer that writes each member as its name, as those of `csp.Enum` and `ccflow.enums.Enum` do.

A JSON-only serializer has to return a value of the field's own type, because the column's type comes from the field's annotation: one that formats a `float` as text fails the update, which is logged and dropped. Dates and times are the exception, and may be returned as ISO 8601 text. The serializer is not run on a field the record leaves unset.

### Changing a channel's columns

Declare a transform in the channel's `Annotated` metadata, beside any `State` or `Stage`. A channel takes one:

```python
from typing import Annotated

from csp import ts
from csp_gateway import Column, GatewayChannels, PerspectiveTransforms


def summarize_legs(order: Order) -> str:
    return " | ".join(f"{leg.symbol} {leg.quantity:g}" for leg in order.legs)


class MyChannels(GatewayChannels):
    orders: Annotated[ts[Order], PerspectiveTransforms.columns(legs=Column(str, summarize_legs))] = None
    quotes: Annotated[ts[Quote], PerspectiveTransforms.stringify_lists(separator="|", front="", end="")] = None
    books: Annotated[ts[Book], PerspectiveTransforms.columns(account=str, total=float)] = None
```

The marker goes around the time series. `ts[Annotated[Order, ...]]` is refused when the channels class is defined, as csp takes no `Annotated` type for a time series.

| Transform                                            | Gives                                                                                                           |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `columns(name=type, name=Column(type, value))`       | The named columns. A type alone reads the attribute of that name; a `Column`'s `value` gets the record.         |
| `stringify_lists(separator=",", front="[", end="]")` | Each field that is a list of scalars or enums as one text column. A list of structs is left as it is.           |
| `batch(schema, build)`                               | The table `build` returns for each batch of records, which must have the columns of the `pyarrow.Schema` given. |

A column's type is a Python type (`str`, `int`, `float`, `bool`, `datetime`, `date`, or a `list` of one), or a `pyarrow.DataType` for anything else: an Arrow struct type gives dotted columns, as a nested struct does.

For a [row type](#row-types) whose fields are read, `columns` takes the place of the fields it names and adds to the rest, which are read as before. For any other type, a plain class included, the columns declared are all the table has. A record that is a `dict` has its items read in place of attributes. A missing attribute or item is a null cell. A value that is not of the column's type fails that batch's update, and the error logged gives the channel and the column.

In an update to an indexed table, a column that reads its field, as one declared with a type alone or made by `stringify_lists` does, is left out where the record leaves that field unset, so the row keeps its value as it would for the field. A column with a `value` is computed and sent with every update, which makes it safe to index a table by.

A `Column`'s `value` gets the record itself, not a `model_dump()` of it, so nested structs are struct instances and no pydantic serializer of the field applies. It must not change the record. Excluding a declared column by name, with `excluded_columns`, drops it.

To show a dict field as one column per key, declare it as an Arrow struct of the keys: `columns(tags=pyarrow.struct([("x", pyarrow.int64()), ("y", pyarrow.int64())]))` gives `tags.x` and `tags.y`. To leave a column out, name it in the table's `excluded_columns`.

### Transforming ticks before they are encoded

An `EngineTransforms` marker puts a csp node between the channel and its Perspective tables. The tables are made of what the node returns, and the channel itself, with every other module that reads it, still has the ticks as they are:

```python
from datetime import timedelta

from csp_gateway import EngineTransforms


class FlatOrder(csp.Struct):
    symbol: str
    quantity: float


@csp.node
def flatten(order: ts[Order]) -> ts[FlatOrder]:
    if csp.ticked(order):
        return FlatOrder(symbol=order.symbol, quantity=sum(leg.quantity for leg in order.legs))


class MyChannels(GatewayChannels):
    orders: Annotated[ts[Order], EngineTransforms.node(flatten)] = None
    quotes: Annotated[ts[Quote], EngineTransforms.conflate("symbol", timedelta(seconds=1))] = None
    marks: Annotated[ts[Mark], EngineTransforms.sample(timedelta(seconds=5))] = None
```

| Transform                   | Gives                                                                                   |
| --------------------------- | --------------------------------------------------------------------------------------- |
| `node(fn)`                  | The time series a csp node or graph returns for the channel's. It can be of any type.   |
| `conflate(keyby, interval)` | At the end of each `interval`, the last record to tick in it for each value of `keyby`. |
| `sample(interval)`          | The last record to tick in each `interval`, and nothing for an interval with no tick.   |

Several on one channel apply in the order declared, and a `PerspectiveTransforms` marker on the same channel then applies to what they give. A transform is given the channel's records one at a time: a list channel is unrolled and a dict basket's keys are merged first. So `sample` keeps one record of a list or a basket, where `conflate` keeps one for each key. A node that returns a list has it unrolled in turn. The type a node returns has to be a [row type](#row-types), or have its columns declared: a node that returns a `dict` needs `PerspectiveTransforms.columns` beside it.

A node runs on the csp engine thread for every tick, where a `PerspectiveTransforms` marker costs the engine nothing. Use one for what needs state, or to send Perspective less. On the benchmark's record with a list of ten structs, a node that builds a `dict` or a `csp.Struct` adds about 1 µs a tick, and one that builds a `GatewayStruct` about 4 µs.

### Row types

A channel's records, or those in its lists or dict basket, can be of any of these types with no transform. The columns come from the type's fields:

| Type                 | Columns read                                                                                         |
| -------------------- | ---------------------------------------------------------------------------------------------------- |
| `GatewayStruct`      | Natively where there is no serializer, as above. Fields a record leaves unset are null.              |
| pydantic `BaseModel` | As a `GatewayStruct`. This includes ccflow models.                                                   |
| dataclass            | From the attributes.                                                                                 |
| `csp.Struct`         | From the attributes. Fields a record leaves unset are null.                                          |
| `msgspec.Struct`     | From the attributes. `msgspec` is not a dependency of the gateway, and is used only where installed. |

Fields map to columns the same way for each: numbers, text, booleans, dates and times are columns of their own, enums are their names, lists and nested records stay nested for Perspective to flatten, a dict of scalars is a map, and any other dict is JSON text. A list's elements can be optional, which is a null among them, or text and enums together, which are text. A field of another type is left out with a warning.

Any of these can hold records of any other, alone or in a list, and each record is read the way its own type is wherever it is held: a pydantic model held in a dataclass has its serializers applied and the fields it leaves unset null, and a dataclass held in a pydantic model is read from its attributes. A serializer on the field of a model that holds one of the other record types does not apply to it. Nothing validates what a dataclass holds once it is made, so where a record held by a pydantic model has a value of another type than its field's, its columns are null for that batch and the log says so once. In a channel whose own records are of one of the other types, such a value fails the batch's update, and the error logged gives the column. A record type that holds itself, such as a tree node, has no column for the fields that do.

A channel of any other type, a `dict` or a plain class included, needs `PerspectiveTransforms.columns` or `batch` to be shown, and the gateway fails at startup if it is selected for Perspective without one.

The plain columns of every one of these are read by the [native column reader](#the-native-column-reader), as are the columns a plain class declares with a type alone. On the benchmark's flat record of ten columns, a batch of 5,000 takes about 0.1 µs a record to encode as a dataclass or a `msgspec.Struct`, 0.2 as a `GatewayStruct`, and 0.25 as a `csp.Struct`. A batch with a value the reader does not take, such as a numpy integer in an `int` field, is built by pyarrow instead, at about 0.7 µs a record.

### The native column reader

The `csp-gateway` wheel has a Rust extension, `csp_gateway.csp_gateway`, that reads numbers, strings, booleans, enums, dates and times into Arrow buffers in one pass over a batch. With it, the 10,000 records without a serializer above take about 2 ms. It reads a pydantic model's fields from its `__dict__`, and those of a dataclass, `csp.Struct` or `msgspec.Struct` as attributes, so a property is run as Python would run it. A whole number in a float field is read as the float. pyarrow builds the same columns for a batch with a value of another type than its column's, or a `dict` among its records, and wherever the extension is not installed, as with the `csp-gateway-client` wheel.

### Table and column descriptions

Perspective shows a description of each table and column in its workspace panel and column settings, and its agent reads them along with the schema. `MountPerspectiveTables` takes them from the struct type and the channel, so there is nothing to configure:

```python
class Order(GatewayStruct):
    """One row per order sent to the market."""

    symbol: str = Field(description="Ticker.")
    price: float = Field(gt=0, description="Limit price in **USD**.")
    venue: Venue


class MyChannels(GatewayChannels):
    orders: ts[Order] = Field(None, description="Orders accepted today.")
    rejects: ts[Order] = None
```

- **Table**: the channel's `Field(description=...)`, or else the struct type's own docstring. Here `orders` is "Orders accepted today." and `rejects` is "One row per order sent to the market."
- **Column**: the field's `Field(description=...)`. The fields of a nested struct, or of the structs in a list, are described under their dotted column names, such as `venue.name`.
- Descriptions are markdown, and fixed once the table is created.
- A table made by `server_views` keeps the descriptions of its columns, but has none of its own.
- A `client-server` table (the default architecture) is shown from a copy in the browser, which has the descriptions of the columns but not of the table. Use the `server` architecture for a table whose own description should show.

A column declared by a transform is described by its `Column`, as in `Column(str, summarize_legs, description="The legs, one after another.")`. A dataclass, `csp.Struct` or `msgspec.Struct` type gives its docstring as the table's description. A dataclass field is described by a `description` in its `metadata`, and a field of any of them by a `msgspec.Meta` or pydantic `Field` in its `Annotated` metadata.

The descriptions leave out excluded columns. A description of a column the table does not have is left out too: with `list_flatten: stringify`, for instance, a list of structs is one text column, and the columns inside it are not there to describe.

### Moving from the struct methods

Earlier releases changed a table through methods on the struct type, which are removed with `PerspectiveUtilityMixin`. Each has a replacement on the channel:

| Removed                                    | In its place                                                                               |
| ------------------------------------------ | ------------------------------------------------------------------------------------------ |
| `psp_field_overrides` returning `PspField` | `PerspectiveTransforms.columns(field=Column(type, value))`, where `value` gets the record  |
| `PspField(arrow_type)` with no `convert`   | `columns(field=arrow_type)`                                                                |
| `psp_arrow_encoder` adding exclusions      | The table's `excluded_columns`                                                             |
| `psp_schema` naming the keys of a dict     | `columns(field=pyarrow.struct([...]))`                                                     |
| `psp_prepare` filling a derived field      | `columns(field=Column(type, value))`, or an `EngineTransforms.node`                        |
| `psp_metadata`                             | The docstring, `Field(description=...)`, and `Column(..., description=...)`                |
| `MyStruct.psp_schema()`                    | `psp_schema(MyStruct)` and `PspArrowEncoder(MyStruct)` from `csp_gateway.utils.struct.psp` |

`Controls` filled its `data_str` field for Perspective with `psp_prepare`. Its table now shows `data`, as JSON text, and `data_str` only where the REST API has filled it.

An override applied wherever its struct type was held in another. A `columns` transform applies to the channel's own fields: to change a column inside a nested struct, declare the field that holds it.

## MountRestRoutes

`MountRestRoutes` enables the [REST API](API).

> [!NOTE]
>
> The REST API is launched when starting the `Gateway` instance with `rest=True`

### Configuration

```yaml
modules:
  mount_rest_routes:
    _target_: csp_gateway.MountRestRoutes
    force_mount_all: True
    batch_size: 500
    materialize: True
```

> [!WARNING]
>
> `force_mount_all: True` force mounts all channels as read/write.
> This is convenient for debugging, but might not be ideal in production.

[API](API) endpoints can also be configured individually:

- **mount_last** (`ChannelSelection`): channels to include in last routes
- **mount_next** (`ChannelSelection`): channels to include in next routes
- **mount_send** (`ChannelSelection`): channels to include in send routes
- **mount_stage** (`ChannelSelection`): channels to include in stage routes (automatically includes channels with `Stage()` annotation or `set_stage` call)
- **mount_state** (`ChannelSelection`): channels to include in state routes
- **mount_lookup** (`ChannelSelection`): channels to include in lookup routes. `GatewayStruct` records register themselves for lookup, and the records of a channel with an [`Identity`](Overview#markers) are registered as they tick. A channel of any other type, such as a plain Pydantic model with no `Identity` or `int`, gets no lookup route and is not listed.
- **batch_size** (`int`, default `500`): maximum number of records encoded per JSON batch. Must be positive.
- **materialize** (`bool`, default `True`): encode the complete JSON response in memory before sending headers, with `Content-Length`. When `False`, stream encoded batches without `Content-Length`.

Batching applies to record-array responses from `last`, `next`, `send`, `state`, and `lookup`.
With `materialize: False`, a serialization error after headers have been sent can leave an incomplete JSON response.
State queries still collect their results before serialization; batching does not bound query memory.
Middleware that reads and rebuilds responses, including `AuthFilterMiddleware`, may materialize them independently.

> [!IMPORTANT]
>
> `send` is only available if a `GatewayModule` has called `add_send_channel` or `force_mount_all` is `True`.

## MountWebSocketRoutes

`MountWebSocketRoutes` enables the [Websocket API](API).

> [!NOTE]
>
> The Websocket API is launched when starting the `Gateway` instance with `rest=True`

### Configuration

```yaml
modules:
  mount_websocket_routes:
    _target_: csp_gateway.MountWebSocketRoutes
```

It has a few additional configuration options:

- **readonly** (`bool=False`): disallow sending in data back to the `Gateway`
- **ping_time_s** (`int=1`): configure the default websocket ping (keepalive) interval in seconds
- **selection** (`ChannelSelection`): configure which channels are available for websocket streaming
- **prefix** (`str="/stream"`): configure the websocket endpoint path

## PrintChannels

`PrintChannels` is a simple `GatewayModule` to print channel ticks to stdout.

### Configuration

```yaml
print_channels:
  _target_: csp_gateway.PrintChannels
  selection:
    include:
      - channel_one
      - channel_two
```

## PublishDatadog

`PublishDatadog` is a `GatewayModule` for publishing events and metrics to [Datadog](https://www.datadoghq.com/). It integrates with Datadog's API to send monitoring data from your Gateway.

Import from [`csp_gateway.server.modules.metrics`](../../csp_gateway/server/modules/metrics/__init__.py); existing root and `logging` import paths remain supported.

The combined publisher uses one worker queue for events and metrics and sends one startup event.

### Configuration

```yaml
modules:
  datadog:
    _target_: csp_gateway.PublishDatadog
    events_channel: my_events_channel
    metrics_channel: my_metrics_channel
    dd_tags:
      environment: production
      service: my-gateway
    dd_latency_log_threshold_seconds: 30
    include_monitoring_id: false
```

Configuration options:

- **events_channel** (`Optional[str]`): Channel containing `MonitoringEvent` objects to publish
- **metrics_channel** (`Optional[str]`): Channel containing `MonitoringMetric` objects to publish
- **dd_tags** (`Optional[Dict[str, str]]`): Tags to include with all Datadog submissions
- **dd_latency_log_threshold_seconds** (`int = 30`): Log a warning if Datadog API calls exceed this duration
- **include_monitoring_id** (`bool = False`): Include `monitoring_id` in metric submissions. When false, the tag is omitted even if supplied in `dd_tags` or metric tags. Event tags are unaffected.

> [!NOTE]
>
> Requires the `datadog` package to be installed.

### PublishMetricsDatadog

[`PublishMetricsDatadog`](../../csp_gateway/server/modules/metrics/datadog.py) publishes metrics without sending native events or a startup event.
It accepts the shared Datadog settings and metric-specific options above, but not `events_channel`.

```yaml
modules:
  metrics:
    _target_: csp_gateway.PublishMetricsDatadog
    metrics_channel: my_metrics_channel
    include_monitoring_id: false
```

### PublishEventsDatadog

[`PublishEventsDatadog`](../../csp_gateway/server/modules/logging/datadog_events.py) publishes native events, including the startup notification.
It accepts the shared Datadog settings and `events_channel`, but not `metrics_channel` or `include_monitoring_id`.

```yaml
modules:
  events:
    _target_: csp_gateway.PublishEventsDatadog
    events_channel: my_events_channel
```

## PublishOpsGenie

`PublishOpsGenie` creates alerts and manages heartbeats in [OpsGenie](https://www.atlassian.com/software/opsgenie), using one shared API client.

Import from [`csp_gateway.server.modules.alerts`](../../csp_gateway/server/modules/alerts/__init__.py); existing root and `logging` import paths remain supported.

### Configuration

```yaml
modules:
  opsgenie:
    _target_: csp_gateway.PublishOpsGenie
    ops_api_key: ${oc.env:OPSGENIE_API_KEY}
    events_channel: my_events_channel
    metrics_channel: my_metrics_channel
    ops_heartbeat_name: my-gateway
```

Configuration options:

- **ops_api_key** (`str`): OpsGenie API key
- **events_channel** (`Optional[str]`): Channel containing `MonitoringEvent` objects to publish as alerts
- **metrics_channel** (`Optional[str]`): Channel containing `MonitoringMetric` objects; only metrics named by `ops_heartbeat_metric_name` are pinged
- **ops_heartbeat_name** (`str`): Heartbeat name; required by the combined publisher even when only alerts are configured

> [!NOTE]
>
> Requires the `opsgenie-sdk` package to be installed.

### PublishAlertsOpsGenie

[`PublishAlertsOpsGenie`](../../csp_gateway/server/modules/alerts/opsgenie.py) publishes alerts without requiring or managing a heartbeat.
It accepts the shared OpsGenie settings and alert-specific options, including severity thresholds and alias tags.

```yaml
modules:
  alerts:
    _target_: csp_gateway.PublishAlertsOpsGenie
    ops_api_key: ${oc.env:OPSGENIE_API_KEY}
    events_channel: my_events_channel
```

### PublishHeartbeatsOpsGenie

[`PublishHeartbeatsOpsGenie`](../../csp_gateway/server/modules/heartbeats/opsgenie.py) provisions a heartbeat, pings it for matching metrics, and disables it on shutdown.
It accepts the shared OpsGenie settings and heartbeat-specific options, but not alert channel or filtering settings.
The default metric name is `heartbeat`; `ops_heartbeat_name` is required.

```yaml
modules:
  heartbeats:
    _target_: csp_gateway.PublishHeartbeatsOpsGenie
    ops_api_key: ${oc.env:OPSGENIE_API_KEY}
    ops_heartbeat_name: my-gateway
    metrics_channel: my_metrics_channel
```

## PublishSQLA

`PublishSQLA` is a `GatewayModule` for persisting channel data to a SQL database using SQLAlchemy. It writes channel ticks to database tables for persistence and later analysis.

### Configuration

```yaml
modules:
  sql:
    _target_: csp_gateway.PublishSQLA
    connection_string: postgresql://user:pass@localhost/db
    selection:
      include:
        - my_channel
    table_prefix: gateway_
```

Configuration options:

- **connection_string** (`str`): SQLAlchemy database connection string
- **selection** (`ChannelSelection`): Which channels to persist
- **table_prefix** (`str`): Prefix for generated table names

## PublishSymphony

`PublishSymphony` is a `GatewayModule` for publishing messages to [Symphony](https://symphony.com/), an enterprise communication platform.

Import from [`csp_gateway.server.modules.chat`](../../csp_gateway/server/modules/chat/__init__.py); existing root and `logging` import paths remain supported.

### Configuration

```yaml
modules:
  symphony:
    _target_: csp_gateway.PublishSymphony
    bot_username: my-bot
    bot_private_key_path: /path/to/key.pem
    stream_id: stream123
    messages_channel: my_messages_channel
```

> [!NOTE]
>
> Requires Symphony SDK packages to be installed.

## ReplayEngineJSON

`ReplayEngineJSON` is a `GatewayModule` for replaying recorded JSON data through channels. This is useful for testing, backtesting, or debugging with historical data.

### Configuration

```yaml
modules:
  replay_json:
    _target_: csp_gateway.ReplayEngineJSON
    file_path: /path/to/data.json
    selection:
      include:
        - channel_one
        - channel_two
```

Configuration options:

- **file_path** (`str`): Path to the JSON file containing recorded data
- **selection** (`ChannelSelection`): Which channels to replay

## ReplayEngineKafka

`ReplayEngineKafka` is a `GatewayModule` for replaying data from Kafka topics through Gateway channels. It consumes messages from Kafka and injects them into the CSP graph.

### Configuration

```yaml
modules:
  replay_kafka:
    _target_: csp_gateway.ReplayEngineKafka
    broker: localhost:9092
    topics:
      - my_topic
    selection:
      include:
        - channel_one
```

Configuration options:

- **broker** (`str`): Kafka broker address
- **topics** (`List[str]`): Topics to consume from
- **selection** (`ChannelSelection`): Which channels to populate
- **group_id** (`Optional[str]`): Kafka consumer group ID
- **start_offset** (`str`): Where to start consuming (earliest, latest, etc.)

> [!NOTE]
>
> Requires the `csp[kafka]` package to be installed.
