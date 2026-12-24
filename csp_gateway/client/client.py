import logging
import os
import sys
from abc import abstractmethod
from asyncio import (
    AbstractEventLoop,
    Future,
    Queue,
    get_event_loop,
    new_event_loop,
    run_coroutine_threadsafe,
    set_event_loop,
    wait_for,
    wrap_future,
)
from collections.abc import Callable
from contextlib import aclosing
from copy import deepcopy
from dataclasses import is_dataclass
from enum import Enum
from functools import lru_cache
from importlib import import_module
from threading import Thread
from typing import TYPE_CHECKING, Any, Literal, Union, cast

import httpx2
from httpx2 import AsyncClient as httpx2_AsyncClient, Response, get as GET, patch as PATCH, post as POST, put as PUT
from jsonref import replace_refs
from nest_asyncio import apply as applyAsyncioNesting
from packaging import version
from pydantic import AliasChoices, Field, PrivateAttr, TypeAdapter, field_validator, model_validator

try:
    from ccflow import BaseModel
except ImportError:
    from pydantic import BaseModel
try:
    from meteorjson import JSONDecodeError, dumps as orjson_dumps, loads

    def dumps(obj):
        """Wrapper for meteorjson.dumps that returns a string instead of bytes."""
        return orjson_dumps(obj).decode("utf-8")

except ImportError:
    from json import JSONDecodeError, loads

if TYPE_CHECKING:
    from aiohttp import ClientSession
    from pandas import DataFrame as PandasDataFrame
    from polars import DataFrame as PolarsDataFrame

from ..utils import (
    Query,
    ServerRouteNotFoundException,
    ServerRouteNotMountedException,
    ServerUnknownException,
    ServerUnprocessableException,
    get_thread,
)

__all__ = (
    "AsyncClient",
    "AsyncGatewayClient",
    "AsyncGatewayClientMixin",
    "BaseGatewayClient",
    "Client",
    "ClientConfig",
    "ClientConfiguration",
    "GatewayClient",
    "GatewayClientConfig",
    "GatewayClientConfiguration",
    "ResponseType",
    "ResponseWrapper",
    "ReturnType",
    "SyncGatewayClient",
    "SyncGatewayClientMixin",
)

log = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 10.0
_PANDAS_TYPE_MAPPING = {
    "string": "string",
    "integer": "int64",
    "number": "float64",
    "boolean": "bool",
    "object": "object",
}

_POLARS_TYPE_MAPPING = {
    "string": "String",
    "integer": "Int64",
    "number": "Float64",
    "boolean": "Boolean",
    "object": "Object",
}


class ReturnType(str, Enum):
    """Enum specifying how the client should return response data.

    Attributes:
        Raw: Return raw JSON data as a dictionary
        JSON: Alias for Raw - return raw JSON data as a dictionary
        Pandas: Return data as a pandas DataFrame
        Polars: Return data as a polars DataFrame
        Struct: Return data as the original struct type (requires type_ in openapi_extra)
        Wrapper: Return data wrapped in a ResponseWrapper object
    """

    Raw = "raw"
    JSON = "json"
    Pandas = "pandas"
    Polars = "polars"
    Struct = "struct"
    Wrapper = "wrapper"


def _openapi_to_dataframe_dtypes(schema, path, df_type_mapping):
    res = {}
    for column, properties in schema["properties"].items():
        if "properties" in properties:
            res.update(_openapi_to_dataframe_dtypes(properties, path + column + ".", df_type_mapping))
            continue
        if "anyOf" in properties:
            # This schema value can be one of many types
            new_multi_type = list(filter(lambda d: d.get("type") != "null", properties["anyOf"]))
            if len(new_multi_type) > 1:
                # Multiple non-null types, keep the type as object
                openapi_type = "object"
            else:
                properties = new_multi_type[0]
                # Only 1 non-null type, use that as the type
                if "properties" in properties:
                    res.update(_openapi_to_dataframe_dtypes(properties, path + column + ".", df_type_mapping))
                    continue
                openapi_type = new_multi_type[0].get("type")
        else:
            openapi_type = properties.get("type")
        dataframe_type = df_type_mapping.get(openapi_type, df_type_mapping.get("object"))
        res[path + column] = dataframe_type
    return res


def _normalize_field(field: str) -> str:
    if "/" in field:
        return field.split("/")[0] + "/"
    return field


def _get_schema(spec: dict[str, Any], path: str) -> dict[str, Any] | None:
    if (paths := spec.get("paths")) is None:
        return None

    if (path_data := paths.get(path)) is None:
        # could be a lookup for an id, or a key
        base_path = path.rpartition("/")[0]
        if (possible_path := paths.get(base_path + "/{id}")) is not None or (possible_path := paths.get(base_path + "/{key}")) is not None:
            path_data = possible_path
        else:
            return None

    response_type = "get" if "get" in path_data else "post"
    try:
        return path_data[response_type]["responses"]["200"]["content"]["application/json"]["schema"]
    except KeyError:
        return None


def _get_type_name(spec: dict[str, Any], path: str) -> str | None:
    """Get the fully qualified type name from the openapi_extra type_ field.

    Args:
        spec: The OpenAPI specification dictionary
        path: The API path to look up

    Returns:
        The fully qualified type name (e.g., 'csp_gateway.server.demo.omnibus.ExampleData')
        or None if not found.
    """
    if (paths := spec.get("paths")) is None:
        return None

    if (path_data := paths.get(path)) is None:
        # could be a lookup for an id, or a key
        base_path = path.rpartition("/")[0]
        if (possible_path := paths.get(base_path + "/{id}")) is not None or (possible_path := paths.get(base_path + "/{key}")) is not None:
            path_data = possible_path
        else:
            return None

    response_type = "get" if "get" in path_data else "post"
    return path_data[response_type].get("type_")


def _raiseIfNotMounted(foo: Callable) -> Callable:
    group = foo.__name__

    def _wrapped_foo(self: Any, field: str = "", *args: Any, **kwargs: Any) -> Any:
        if not self._initialized:
            self._initialize()
        check_field = _normalize_field(field)

        if check_field and check_field not in self._mounted_apis[group]:
            raise ServerRouteNotMountedException(f"Route not mounted in group {group}: {field}")
        return foo(self, field, *args, **kwargs)

    return _wrapped_foo


@lru_cache(maxsize=1)
def _host(config) -> str:
    host = config.host
    if not host.startswith(("http://", "https://")):
        if config.port == 443:
            # Force https
            host = f"https://{host}"
        elif config.port == 80:
            host = f"http://{host}"
        else:
            host = f"{config.protocol}://{host}"
    host = host.removesuffix("/")
    if config.port and config.port not in (80, 443):
        host += f":{config.port}"

    return host


class GatewayClientConfig(BaseModel):
    """Connection details for a gateway client.

    Fields not passed explicitly are read from environment variables named after the upper-cased
    field (``HOST``, ``PORT``, ``API_KEY``, ...), the convention the server's ``Settings`` uses
    (e.g. ``PORT``, ``API_PREFIX``), before falling back to the defaults. Passing either
    ``api_key`` or ``bearer_token`` explicitly stops both being read from the environment.
    """

    model_config = {"extra": "forbid"}  # To raise error on misspelling/misspecification

    protocol: Literal["http", "https"] = "http"
    host: str = "localhost"
    port: int | None = Field(default=8000, ge=1, le=65535, description="Port number for the gateway server")
    api_prefix: str = Field(default="api", description="Top level path segment the gateway serves its API under.")
    api_version: str = Field(
        default="v1",
        description="API version to talk to. `GET /{api_prefix}` on the gateway lists the versions it serves.",
    )
    api_key: str = ""
    bearer_token: str | None = None
    return_type: ReturnType = Field(
        default=ReturnType.Raw,
        description="Determines how REST request responses should be returned. Options: 'raw' (JSON dict), 'pandas' (DataFrame), 'polars' (DataFrame), 'struct' (original type), 'wrapper' (ResponseWrapper object).",
    )

    @property
    def api_route(self) -> str:
        """The path prefix requests are issued under, e.g. ``/api/v1``."""
        return f"/{self.api_prefix.strip('/')}/{self.api_version.strip('/')}"

    @model_validator(mode="before")
    @classmethod
    def _split_api_route(cls, values):
        if isinstance(values, dict) and (api_route := values.pop("api_route", None)) is not None:
            log.warning("api_route is deprecated, please use api_prefix and api_version instead")
            prefix, _, version = api_route.strip("/").rpartition("/")
            values.setdefault("api_prefix", prefix or "api")
            values.setdefault("api_version", version)
        return values

    @model_validator(mode="before")
    @classmethod
    def _read_environment(cls, values):
        if not isinstance(values, dict):
            return values
        by_name = cls.model_config.get("validate_by_name") or cls.model_config.get("populate_by_name")
        given, keys = set(), {}
        for name, field in cls.model_fields.items():
            aliases = [
                field.alias,
                *(field.validation_alias.choices if isinstance(field.validation_alias, AliasChoices) else [field.validation_alias]),
            ]
            aliases = [alias for alias in aliases if isinstance(alias, str)]
            if name in values or any(alias in values for alias in aliases):
                given.add(name)
            keys[name] = name if by_name or not aliases else aliases[0]
        if "api_route" in values:
            given |= {"api_prefix", "api_version"}
        if given & {"api_key", "bearer_token"}:
            given |= {"api_key", "bearer_token"}
        environment = {keys[name]: value for name in cls.model_fields if name not in given and (value := os.environ.get(name.upper()))}
        return {**values, **environment} if environment else values

    @field_validator("return_type", mode="before")
    @classmethod
    def _promote_return_type(cls, v):
        """Allow string values to be promoted to ReturnType enum."""
        if isinstance(v, str):
            return ReturnType(v)
        return v

    @model_validator(mode="after")
    def validate_config(self):
        if self.port is not None and self.port < 1:
            raise ValueError("Port must be a positive integer")
        if self.host.startswith("http"):
            # Switch protocol to host
            protocol, host = self.host.split("://")
            self.__dict__["protocol"] = protocol
            self.__dict__["host"] = host
        if self.bearer_token and self.api_key:
            raise ValueError("Cannot provide both bearer_token and api_key. Choose one authentication method.")
        return self

    def __hash__(self):
        return hash(self.model_dump_json())

    def _streaming_session(self):
        import ipaddress
        from urllib.parse import urlsplit

        from aiohttp import ClientSession, TraceConfig

        if not self.bearer_token:
            return ClientSession()
        endpoint = urlsplit(_host(self))
        if endpoint.scheme != "https":
            host = endpoint.hostname or ""
            try:
                loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                loopback = host == "localhost"
            if not loopback:
                raise ValueError("Bearer WebSocket streaming requires HTTPS for non-loopback hosts")
        trace = TraceConfig()

        async def reject_redirect(session, context, parameters):
            raise RuntimeError("Credentialed WebSocket redirects are not followed")

        trace.on_request_redirect.append(reject_redirect)
        return ClientSession(headers={"Authorization": f"Bearer {self.bearer_token}"}, trace_configs=[trace])


class ResponseWrapper(BaseModel):
    json_data: Any
    openapi_schema: dict[str, Any] | None = None
    type_name: str | None = None

    @field_validator("openapi_schema", mode="after")
    def validate_openapi_schema(cls, v):
        # we have a list of items, so we get the properties for those
        if v is not None and (schema := v.get("items")) is not None:
            return schema
        return v

    def is_empty(self):
        return bool(self.json_data)

    def as_json(self):
        return self.json_data

    def as_struct(self) -> Any | list[Any]:
        """Convert JSON data to the original struct type using the type_ from openapi_extra.

        This method uses the fully qualified type name stored in openapi_extra to
        dynamically import and instantiate the appropriate struct class.

        Returns:
            A single struct instance or a list of struct instances, depending on the JSON data.

        Raises:
            ValueError: If no type_name is available or the type cannot be imported.

        Example:
            >>> resp = client.last("example")  # with return_type=ReturnType.Wrapper
            >>> structs = resp.as_struct()  # Returns List[ExampleData]
        """
        if not self.type_name:
            raise ValueError("Cannot convert to struct: no type_name available. Ensure the route has 'type_' defined in openapi_extra.")

        # Import the class dynamically
        try:
            module_path, class_name = self.type_name.rsplit(".", 1)
            module = import_module(module_path)
            struct_class = getattr(module, class_name)
        except (ValueError, ImportError, AttributeError) as e:
            raise ValueError(f"Cannot import type '{self.type_name}': {e}") from e

        # Convert JSON to struct instances using type_adapter if available (for GatewayStruct types)
        # or model_validate for pydantic types, or direct instantiation for simple types
        if not self.json_data:
            return []

        if hasattr(struct_class, "type_adapter"):
            # GatewayStruct and csp.Struct types, which have their own
            _create_instance = struct_class.type_adapter().validate_python
        elif hasattr(struct_class, "model_validate"):
            # Standard pydantic models
            _create_instance = struct_class.model_validate
        elif is_dataclass(struct_class):
            # Through pydantic, so that the dataclasses it holds are made too
            _create_instance = TypeAdapter(struct_class).validate_python
        elif "msgspec" in sys.modules and issubclass(struct_class, sys.modules["msgspec"].Struct):
            from msgspec import convert

            def _create_instance(item):
                # With text keys read as the key's type, as the server reads them
                return convert(item, struct_class, str_keys=True)

        else:

            def _create_instance(item):
                # Fall back to direct instantiation
                return struct_class(**item)

        if isinstance(self.json_data, list):
            return [_create_instance(item) for item in self.json_data]
        else:
            return _create_instance(self.json_data)

    def as_pandas_df(self) -> "PandasDataFrame":
        try:
            import pandas as pd
        except ImportError:
            log.exception("Must have pandas installed to use `as_pandas_df`")
            raise
        if self.openapi_schema is None:
            log.warning(f"No matching schema found for {self.json_data}")
            return pd.json_normalize(self.json_data or {})
        if "properties" not in self.openapi_schema:
            # we have a list of non-dicts, return a single column dataframe
            typ = _PANDAS_TYPE_MAPPING.get(self.openapi_schema.get("type"), "object")
            return pd.DataFrame(self.json_data or {}).astype(typ)
        pandas_dtypes = _openapi_to_dataframe_dtypes(self.openapi_schema, "", _PANDAS_TYPE_MAPPING)
        if self.json_data:
            res = pd.json_normalize(self.json_data)
            # we do this to not change the order of columns
            columns = {col: True for col in res.columns}
            for col in pandas_dtypes:
                if col not in columns:
                    columns[col] = True
            # We might have some columns missing data,
            # such as attributes on the structs that are dicts.
            res = res.reindex(columns=columns.keys(), fill_value=None)
            return res.astype(dict(pandas_dtypes.items()))
        # No data
        else:
            return pd.DataFrame({k: pd.Series(dtype=v) for k, v in pandas_dtypes.items()})

    def as_polars_df(self) -> "PolarsDataFrame":
        try:
            import polars as pl
        except ImportError:
            log.exception("Must have polars installed to use `as_polars_df`")
            raise

        if version.parse(pl.__version__) < version.parse("1.0.0"):
            raise ValueError("Polars version must be 1.0.0 or higher to use json_normalize")

        if self.openapi_schema is None:
            log.warning(f"No matching schema found for {self.json_data}")
            return pl.json_normalize(self.json_data or {})
        if "properties" not in self.openapi_schema:
            typ = getattr(pl, _POLARS_TYPE_MAPPING.get(self.openapi_schema.get("type"), "Object"))
            return pl.DataFrame(self.json_data or []).cast(typ)

        polars_dtypes = _openapi_to_dataframe_dtypes(self.openapi_schema, "", {k: getattr(pl, v) for k, v in _POLARS_TYPE_MAPPING.items()})
        return pl.json_normalize(self.json_data, schema=polars_dtypes)


ResponseType = Union[ResponseWrapper, dict[str, Any], "PandasDataFrame", "PolarsDataFrame", list[Any], Any]


def _get_or_new_event_loop() -> AbstractEventLoop:
    try:
        return get_event_loop()
    except RuntimeError:
        log.debug("Attempted to get event loop without one running, creating a new one...")
        # We need a new event loop if this is running on another thread
        set_event_loop(new_event_loop())
        return get_event_loop()


class BaseGatewayClient(BaseModel):
    # server configuration
    config: GatewayClientConfig = Field(default_factory=GatewayClientConfig)

    http_args: dict[str, Any] = Field(
        default={"follow_redirects": True}, description="Additional arguments to pass to httpx2 requests (e.g., headers, auth, etc.)"
    )

    # Additional initialization for bearer_token
    def __init__(self, config: GatewayClientConfig = None, **kwargs) -> None:
        # Exists for compatibility with positional argument instantiation
        if config is None:
            config = GatewayClientConfig(**kwargs)
        elif kwargs:
            config = GatewayClientConfig(**{**config.model_dump(exclude_unset=True), **kwargs})
        super().__init__(config=config)

    # openapi configureation
    _initialized: bool = PrivateAttr(default=False)
    _openapi_spec: dict[Any, Any] = PrivateAttr(default=None)
    _mounted_apis: dict[str, set] = PrivateAttr(
        default={
            "controls": set(),
            "last": set(),
            "lookup": set(),
            "next": set(),
            "send": set(),
            "stage": set(),
            "state": set(),
        }
    )

    # stream configuration
    _initialized_streaming: Future = PrivateAttr(default=None)
    _request_queue: Queue = PrivateAttr(default=None)
    _event_loop_setup: bool = PrivateAttr(default=False)
    _event_loop: AbstractEventLoop | None = PrivateAttr(default=None)
    _event_loop_thread: Thread | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def validate_client(self):
        # Set Authorization header if bearer_token is provided
        if self.config.bearer_token:
            headers = self.http_args.get("headers", {}).copy()
            headers["Authorization"] = f"Bearer {self.config.bearer_token}"
            self.http_args["headers"] = headers
            self.http_args["follow_redirects"] = False

        if self._event_loop is None:
            self._event_loop = _get_or_new_event_loop()

        if self._initialized_streaming is None:
            self._initialized_streaming = Future(loop=self._event_loop)

        if self._request_queue is None:
            self._request_queue = Queue()

        return self

    def _initializeStreaming(self) -> None:
        if not self._initialized_streaming.done():
            # handle streaming / event loop
            if self._event_loop.is_running():
                # loop is already setup, assume in main thread and use as-is
                self._event_loop_setup = True
            else:
                # setup a new event loop in thread
                self._event_loop_thread = get_thread(target=self._event_loop.run_forever)
                self._event_loop_thread.start()

            self._initialized_streaming.set_result(True)

    def _initialize(self) -> None:
        if not self._initialized:
            # grab openapi spec
            openapi_url = f"{_host(self.config)}/openapi.json"
            openapi_params = {"token": self.config.api_key} if self.config.api_key else None
            response = GET(openapi_url, params=openapi_params, **self.http_args)
            if self.config.bearer_token and 300 <= response.status_code < 400:
                raise ServerUnknownException(
                    f"Schema request returned HTTP {response.status_code}; credentialed redirects are not followed. Configure the final gateway endpoint."
                )
            self._openapi_spec: dict[Any, Any] = replace_refs(
                cast(dict[Any, Any], response.json()),
            )

            # collect mounted routes
            for path in self._openapi_spec["paths"]:
                path = path.replace(self.config.api_route, "")
                for group, subroute in (
                    ("controls", "/controls/"),
                    ("last", "/last/"),
                    ("lookup", "/lookup/"),
                    ("next", "/next/"),
                    ("send", "/send/"),
                    ("stage", "/stage/"),
                    ("state", "/state/"),
                ):
                    if "{channel}" in path:
                        # TODO later
                        continue

                    if path.startswith(subroute):
                        key = path.replace(subroute, "")

                        if "{key}" in key:
                            # dict basket
                            key = key.replace("{key}", "")

                        if "/{id}" in key:
                            # lookup route
                            key = key.replace("/{id}", "")

                        self._mounted_apis[group].add(key)

        # mark self as initialized
        self._initialized = True

    def _buildpath(self, route: str) -> str:
        return f"{self.config.api_route}/{route}"

    def _buildroute(self, route: str) -> str:
        url = f"{_host(self.config)}{self._buildpath(route)}"
        # If using api_key (not bearer_token), add as query param
        extra_params = {}
        if self.config.api_key:
            extra_params["token"] = self.config.api_key
        return url, extra_params

    def _api_path_and_route(self, route: str) -> str:
        return self.config.api_route + "/" + route

    def _buildroutews(self, route: str) -> str:
        host = _host(self.config)
        if host.startswith("http://"):
            host = host.replace("http://", "ws://")
        elif host.startswith("https://"):
            host = host.replace("https://", "wss://")
        # If using api_key (not bearer_token), add as query param
        auth = ""
        if self.config.api_key:
            sep = "&" if "?" in host else "?"
            auth = f"{sep}token={self.config.api_key}"
        return f"{host}{self.config.api_route}/{route}{auth}"

    def _stage_id_param(self, staging_ids: list[str] | None) -> dict[str, Any]:
        """Convert staging_ids to the query param dict for the stage REST API.

        - None -> no 'id' param (server interprets as None)
        - [] -> id="" (server interprets as empty list)
        - ["a", "b"] -> id="a,b"
        """
        if staging_ids is None:
            return {}
        return {"id": ",".join(staging_ids)}

    def _handle_response(self, resp: Response, route: str) -> ResponseType:
        try:
            resp_json = cast(dict[str, Any], resp.json())
        except JSONDecodeError as e:
            resp_json = {"detail": str(e)}
        if resp.status_code == 200:
            return_type = self.config.return_type
            if return_type in (ReturnType.Raw, ReturnType.JSON):
                return resp_json

            path = self._buildpath(route=route)
            schema = _get_schema(spec=self._openapi_spec, path=path)
            type_name = _get_type_name(spec=self._openapi_spec, path=path)
            wrapper = ResponseWrapper(json_data=resp_json, openapi_schema=schema, type_name=type_name)

            if return_type == ReturnType.Wrapper:
                return wrapper
            elif return_type == ReturnType.Pandas:
                return wrapper.as_pandas_df()
            elif return_type == ReturnType.Polars:
                return wrapper.as_polars_df()
            elif return_type == ReturnType.Struct:
                return wrapper.as_struct()
            else:
                return wrapper
        # Errors carry a `detail`, except a heartbeat while the graph is not running, which keeps its usual list body
        detail = resp_json.get("detail") if isinstance(resp_json, dict) else resp_json
        if resp.status_code == 404:
            raise ServerRouteNotFoundException(detail)
        elif resp.status_code == 422:
            raise ServerUnprocessableException(detail)
        raise ServerUnknownException(f"{resp.status_code}: {detail}")

    def _get(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        return self._handle_response(GET(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route)

    async def _getasync(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        async with httpx2_AsyncClient() as client:
            return self._handle_response(
                await client.get(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route
            )

    def _post(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        return self._handle_response(
            POST(resolved_route, params={**params, **extra_params}, json=data, timeout=timeout, **self.http_args), route=route
        )

    async def _postasync(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        async with httpx2_AsyncClient() as client:
            return self._handle_response(
                await client.post(resolved_route, params={**params, **extra_params}, json=data, timeout=timeout, **self.http_args), route=route
            )

    def _delete(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        kwargs: dict[str, Any] = {"params": {**params, **extra_params}, "timeout": timeout, **self.http_args}
        if data is not None:
            kwargs["json"] = data
        return self._handle_response(httpx2.request("DELETE", resolved_route, **kwargs), route=route)

    async def _deleteasync(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        kwargs: dict[str, Any] = {"params": {**params, **extra_params}, "timeout": timeout, **self.http_args}
        if data is not None:
            kwargs["json"] = data
        async with httpx2_AsyncClient() as client:
            return self._handle_response(await client.request("DELETE", resolved_route, **kwargs), route=route)

    def _patch(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        return self._handle_response(PATCH(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route)

    async def _patchasync(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        async with httpx2_AsyncClient() as client:
            return self._handle_response(
                await client.patch(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route
            )

    def _put(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        return self._handle_response(PUT(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route)

    async def _putasync(
        self,
        route: str,
        params: dict[str, Any] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        params = params or {}
        resolved_route, extra_params = self._buildroute(route)
        async with httpx2_AsyncClient() as client:
            return self._handle_response(
                await client.put(resolved_route, params={**params, **extra_params}, timeout=timeout, **self.http_args), route=route
            )

    def _stream(
        self,
        channels: list[str | tuple[str, str]] | None = None,
        callback: Callable | None = None,
        timeout: float | None = None,
    ):
        if callback:
            it = aiter(self._streamAsync(channels=channels))

            async def get_next():
                if timeout is not None:
                    return await wait_for(anext(it), timeout=timeout)
                return await anext(it)

            try:
                if self._event_loop.is_running():
                    applyAsyncioNesting(self._event_loop)
                while True:
                    callback(self._event_loop.run_until_complete(get_next()))
            except StopAsyncIteration:
                return

    async def _streamAsync(self, channels: list[str | tuple[str, str]] | None = None):
        if not self._initialized_streaming.done():
            self._initializeStreaming()

        channels = channels or []

        for channel in channels:
            if isinstance(channel, (list, tuple)) and len(channel) == 2:
                true_channel, key = channel
                await self._subscribe(true_channel, key)
            else:
                await self._subscribe(channel)

        # aclosing makes closing this generator await the connection's cleanup instead of leaving it to a finalizer
        async with aclosing(self._connectAsync()) as messages:
            async for data in messages:
                yield data

    async def _subscribe(self, channel: str, key: str | None = None):
        if not self._initialized_streaming:
            await self._initialized_streaming

        subscription = {"action": "subscribe", "channel": channel}
        if key is not None:
            subscription["key"] = key

        if self._event_loop_setup:
            return await self._request_queue.put(subscription)

        return wrap_future(
            run_coroutine_threadsafe(
                self._request_queue.put(subscription),
                loop=self._event_loop,
            ),
            loop=self._event_loop,
        )

    async def _unsubscribe(self, channel: str, key: str | None = None):
        if not self._initialized_streaming:
            await self._initialized_streaming

        subscription_removal = {"action": "unsubscribe", "channel": channel}
        if key is not None:
            subscription_removal["key"] = key

        if self._event_loop_setup:
            return await self._request_queue.put(subscription_removal)

        return wrap_future(
            run_coroutine_threadsafe(
                self._request_queue.put(subscription_removal),
                loop=self._event_loop,
            ),
            loop=self._event_loop,
        )

    async def _publish(self, channel: str, data: dict[str, Any] | list[Any], key: str | None = None):
        if not self._initialized_streaming:
            await self._initialized_streaming
        send_msg = {"action": "send", "channel": channel, "data": data}
        if key is not None:
            send_msg["key"] = key
        if self._event_loop_setup:
            return await self._request_queue.put(send_msg)

        return wrap_future(
            run_coroutine_threadsafe(
                self._request_queue.put(send_msg),
                loop=self._event_loop,
            ),
            loop=self._event_loop,
        )

    async def _websocketData(self, ws):
        try:
            from aiohttp import WSMsgType
        except ImportError:
            log.exception("Must have aiohttp installed to use async WebSocket streaming")
            raise

        async for msg in ws:
            if msg.type == WSMsgType.TEXT:
                yield ("out", loads(msg.data))
            elif msg.type == WSMsgType.CLOSED or msg.type == WSMsgType.ERROR:
                break

    async def _clientRequests(self):
        # infinite generator to deal with client requests
        if self._event_loop_setup:
            while True:
                yield ("in", await self._request_queue.get())
        else:
            while True:
                yield (
                    "in",
                    await wrap_future(
                        run_coroutine_threadsafe(self._request_queue.get(), loop=self._event_loop),
                        loop=self._event_loop,
                    ),
                )

    def _aiohttp_session(self) -> "ClientSession":
        try:
            return self.config._streaming_session()
        except ImportError:
            log.exception("Must have aiohttp installed to use async WebSocket streaming")
            raise

    async def _connectAsync(self):
        try:
            from aiostream.stream import merge
        except ImportError:
            log.exception("Must have aiostream installed to use async WebSocket streaming")
            raise

        route = self._buildroutews("stream")

        async with self._aiohttp_session() as session, session.ws_connect(route) as ws:
            # merge async generators
            merged = merge(self._websocketData(ws), self._clientRequests())

            async with merged.stream() as streamer:
                async for direction, data in streamer:
                    if direction == "in":
                        # send to server
                        await ws.send_json(data)
                    elif direction == "out":
                        # yield out to client
                        yield data
                    else:
                        # ignore
                        ...

    # Public Functions

    @property
    def openapi_spec(self):
        self._initialize()
        return deepcopy(self._openapi_spec)

    @property
    def mounted_apis(self) -> dict[str, list[str]]:
        """Fields the server mounts under each API group (``last``, ``state``, ...), sorted by name."""
        self._initialize()
        return {group: sorted(fields) for group, fields in self._mounted_apis.items()}

    @abstractmethod
    def controls(self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def last(self, field: str = "", timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def lookup(self, field: str, id: str, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def next(self, field: str = "", timeout: float | None = None) -> ResponseType: ...

    @abstractmethod
    def send(self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def state(self, field: str = "", timeout: float = _DEFAULT_TIMEOUT, query: Query | None = None) -> ResponseType: ...

    @abstractmethod
    def stage(
        self,
        field: str,
        method: str = "list",
        data: Any = None,
        staging_ids: list[str] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType: ...

    @abstractmethod
    def stage_add(self, field: str, data: Any = None, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_new(self, field: str, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_remove(self, field: str, data: Any = None, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_clear(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_release(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_reject(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_list(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stage_lookup(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType: ...

    @abstractmethod
    def stream(self, channels: list[str | tuple[str, str]] | None = None, timeout: float | None = None): ...

    # NOTE: sync version
    # def stream(self, channels: List[str] = None, callback: Callable = None):

    @abstractmethod
    def subscribe(self, field: str = "", key: str | None = None): ...

    @abstractmethod
    def publish(self, field: str, data: Any, key: str | None = None): ...

    @abstractmethod
    def unsubscribe(self, field: str = "", key: str | None = None): ...


class SyncGatewayClientMixin:
    @_raiseIfNotMounted
    def controls(
        self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT, return_type_override: ReturnType | None = None
    ) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        if field in ("shutdown", "start", "stop"):
            res = self._post("{}/{}".format("controls", field), data=data, timeout=timeout)
        else:
            res = self._get("{}/{}".format("controls", field), timeout=timeout)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    @_raiseIfNotMounted
    def last(self, field: str = "", timeout: float = _DEFAULT_TIMEOUT, return_type_override: ReturnType | None = None) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        res = self._get("{}/{}".format("last", field), timeout=timeout)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    @_raiseIfNotMounted
    def lookup(self, field: str, id: str, timeout: float = _DEFAULT_TIMEOUT, return_type_override: ReturnType | None = None) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        res = self._get("{}/{}/{}".format("lookup", field, id), timeout=timeout)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    @_raiseIfNotMounted
    def next(self, field: str = "", timeout: float | None = None, return_type_override: ReturnType | None = None) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        res = self._get("{}/{}".format("next", field), timeout=timeout)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    @_raiseIfNotMounted
    def send(
        self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT, return_type_override: ReturnType | None = None
    ) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        res = self._post("{}/{}".format("send", field), data=data, timeout=timeout)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    @_raiseIfNotMounted
    def state(
        self, field: str = "", timeout: float = _DEFAULT_TIMEOUT, query: Query | None = None, return_type_override: ReturnType | None = None
    ) -> ResponseType:
        if return_type_override is not None:
            old_return_type = self.config.return_type
            self.config.return_type = return_type_override
        params = None if query is None else {"query": query.model_dump_json()}
        res = self._get("{}/{}".format("state", field), timeout=timeout, params=params)
        if return_type_override is not None:
            self.config.return_type = old_return_type
        return res

    # --- Staging methods ---

    @_raiseIfNotMounted
    def stage(
        self,
        field: str,
        method: str = "list",
        data: Any = None,
        staging_ids: list[str] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        """Raw staging API — dispatches to the appropriate HTTP method.

        Args:
            field: Channel name with staging enabled.
            method: One of "add", "remove", "release", "reject", "list", "lookup".
            data: Struct data (as dict) for add/remove operations.
            staging_ids: Optional list of staging IDs to target.
            timeout: Request timeout.
        """
        params = self._stage_id_param(staging_ids)
        route = f"stage/{field}"
        if method == "add":
            return self._post(route, params=params, data=data, timeout=timeout)
        elif method == "remove":
            return self._delete(route, params=params, data=data, timeout=timeout)
        elif method == "release":
            return self._patch(route, params=params, timeout=timeout)
        elif method == "reject":
            return self._post(f"{route}/reject", params=params, timeout=timeout)
        elif method == "list":
            if staging_ids and len(staging_ids) == 1:
                params = {"id": staging_ids[0]}
            return self._get(route, params=params, timeout=timeout)
        elif method == "lookup":
            if staging_ids and len(staging_ids) == 1:
                params = {"id": staging_ids[0]}
            return self._put(route, params=params, timeout=timeout)
        else:
            raise ValueError(f"Unknown stage method: {method}")

    def stage_add(
        self,
        field: str,
        data: Any = None,
        staging_ids: list[str] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        """Add a struct to staging area(s).

        Args:
            field: Channel name.
            data: Struct data (as dict). If None, creates an empty staging area.
            staging_ids: Target staging IDs. None = latest/create new, [] = all.
        """
        return self.stage(field, method="add", data=data, staging_ids=staging_ids, timeout=timeout)

    def stage_new(self, field: str, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Create a new empty staging area.

        Convenience for ``stage_add(field, data=None, staging_ids=None)``.
        """
        return self.stage(field, method="add", data=None, staging_ids=None, timeout=timeout)

    def stage_remove(
        self,
        field: str,
        data: Any = None,
        staging_ids: list[str] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        """Remove struct(s) from staging area(s).

        Args:
            field: Channel name.
            data: Struct to remove. If None, clears entire staging(s).
            staging_ids: Target staging IDs. None = latest, [] = all.
        """
        return self.stage(field, method="remove", data=data, staging_ids=staging_ids, timeout=timeout)

    def stage_clear(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Clear all structs from staging area(s) without releasing.

        Convenience for ``stage_remove(field, data=None, staging_ids=...)``.

        Args:
            field: Channel name.
            staging_ids: Which stagings to clear. None = latest, [] = all.
        """
        return self.stage(field, method="remove", data=None, staging_ids=staging_ids, timeout=timeout)

    def stage_release(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Release staged structs into the channel.

        Args:
            field: Channel name.
            staging_ids: Which stagings to release. None = all.
        """
        return self.stage(field, method="release", staging_ids=staging_ids, timeout=timeout)

    def stage_reject(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Drop staged structs without releasing them.

        Args:
            field: Channel name.
            staging_ids: Which stagings to reject. None = all.
        """
        return self.stage(field, method="reject", staging_ids=staging_ids, timeout=timeout)

    def stage_list(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """List active staging areas with their contents.

        Collects the active staging IDs, then looks up each one's contents.
        Returns a dict of staging_id -> list of structs (same format as stage_lookup).

        Args:
            field: Channel name.
            staging_id: If provided, only include this specific staging ID.
        """
        ids = [staging_id] if staging_id else None
        id_result = self.stage(field, method="list", staging_ids=ids, timeout=timeout)
        # id_result is a list of active staging IDs (or a dict with id -> exists)
        if not id_result:
            return {}
        # Look up contents for all active stages
        return self.stage(field, method="lookup", staging_ids=None, timeout=timeout)

    def stage_lookup(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Look up contents of staging area(s).

        Args:
            field: Channel name.
            staging_id: If provided, look up only this specific staging area.
        """
        ids = [staging_id] if staging_id else None
        return self.stage(field, method="lookup", staging_ids=ids, timeout=timeout)

    def stream(self, channels: list[str | tuple[str, str]] | None = None, callback: Callable | None = None, timeout: float | None = None):
        """Stream data from specified channels with optional key filtering for dict baskets.

        Establishes a synchronous streaming connection to receive real-time updates from the specified channels.
        For dict basket channels, you can subscribe to specific keys by providing tuples of (channel, key).

        Args:
            channels: A list of channel names to subscribe to. For dict basket channels,
                    each entry can be either a string (channel name) or a tuple of
                    (channel_name, key) to subscribe only to a specific key in a dict basket.
            callback: A function that will be called with each received message.
            timeout: Optional timeout in seconds for receiving messages. If no message is received
                    within this time, asyncio.TimeoutError is raised. Useful for detecting dead
                    connections when the server sends regular heartbeats.
        """
        self._stream(channels=channels, callback=callback, timeout=timeout)

    def publish(self, field: str, data: dict[str, Any] | list[Any], key: str | None = None):
        """Publish data to a channel or specific key within a dict basket channel.

        This synchronous method sends data to a specific channel. For dict basket channels,
        a key can be specified to send data to that specific key.

        Args:
            field: The channel name to publish to.
            data: The data to publish.
            key: For dict basket channels, the specific key to publish to. If None, publishes to the entire channel.
        """
        self._event_loop.run_until_complete(self._publish(channel=field, data=data, key=key))

    def subscribe(self, field: str = "", key: str | None = None):
        """Subscribe to a channel or specific key within a dict basket channel.

        This synchronous method subscribes to data updates from a specific channel. For dict basket channels,
        a key can be specified to subscribe only to updates for that specific key.

        Args:
            field: The channel name to subscribe to.
            key: For dict basket channels, the specific key to subscribe to. If None, subscribes to the entire channel.
        """
        self._event_loop.run_until_complete(self._subscribe(channel=field, key=key))

    def unsubscribe(self, field: str = "", key: str | None = None):
        """Unsubscribe from a channel or specific key within a dict basket channel.

        This synchronous method unsubscribes from data updates from a specific channel. For dict basket channels,
        a key can be specified to unsubscribe only from updates for that specific key.

        Args:
            field: The channel name to unsubscribe from.
            key: For dict basket channels, the specific key to unsubscribe from. If None, unsubscribes from the entire channel.
        """
        self._event_loop.run_until_complete(self._unsubscribe(channel=field, key=key))

    def stream_csp(self, subscribe, unsubscribe=None, data=None, push_mode=None, connection_timeout=-1):
        """Stream data bidirectionally with the gateway server over websockets using CSP.

        This method creates a CSP DynamicBasket that streams data from the specified
        channels on the gateway server. Channels can be dynamically added or removed by
        ticking on the `subscribe` and `unsubscribe` inputs. Each channel becomes a key
        in the returned DynamicBasket, with values being the data received for that channel.

        The client will buffer subscribe/unsubscribe/data requests until the connection
        is established. If the server is unavailable, the client will retry with exponential
        backoff according to the connection_timeout parameter.

        Args:
            subscribe: A time series (ts[str]) of channel names to subscribe to.
                Each time this ticks, a new channel is added and a new dynamic output
                key is created in the returned basket.
            unsubscribe: Optional time series (ts[str]) of channel names to unsubscribe from.
                Each time this ticks, the channel is removed and the dynamic key is removed
                from the basket using csp.remove_dynamic_key.
            data: Optional time series (ts[Dict[str, Any]]) to send back through the websocket.
                Each tick will send the data to the server. The dictionary should map
                channel names to the data to send. For example:
                - {"my_channel": {"value": 42}} - sends single dict to channel
                - {"my_channel": [{"value": 1}, {"value": 2}]} - sends list to channel
                - {"ch1": {"v": 1}, "ch2": [{"v": 2}]} - sends to multiple channels
            push_mode: How to handle buffered ticks. Options are:
                - csp.PushMode.LAST_VALUE: Only tick the latest value since the last cycle
                - csp.PushMode.BURST: Tick all buffered values as a list
                - csp.PushMode.NON_COLLAPSING: Tick all events without collapsing (default)
            connection_timeout: How long to wait for the server to be available (in seconds).
                - 0: Expect server to be immediately available at startup
                - -1: Wait indefinitely for the server (default)
                - positive number: Wait up to this many seconds before raising an error

        Returns:
            A csp.DynamicBasket[str, object] where each key is a channel name and values
            are the data (GatewayStruct or dict) received for that channel.

        Raises:
            csp_gateway.client.csp_stream.ConnectionError: If the connection fails or is lost.

        Example:
            >>> import csp
            >>> from datetime import timedelta
            >>> from csp_gateway.client import GatewayClient
            >>>
            >>> @csp.graph
            >>> def my_graph():
            ...     client = GatewayClient(host="localhost", port=8000)
            ...
            ...     # Subscribe to channels dynamically
            ...     subscribe = csp.curve(str, [(timedelta(seconds=0), "channel1"),
            ...                                  (timedelta(seconds=1), "channel2")])
            ...     unsubscribe = csp.curve(str, [(timedelta(seconds=5), "channel1")])
            ...
            ...     # Returns a DynamicBasket where each key is a channel name
            ...     basket = client.stream_csp(subscribe=subscribe, unsubscribe=unsubscribe)
            ...
            ...     # Print the basket as data arrives
            ...     csp.print("basket", basket)
            ...
            ...     # Bidirectional streaming - send data back to server
            ...     outgoing = csp.const({"my_channel": {"value": 42}})
            ...     basket = client.stream_csp(subscribe=subscribe, data=outgoing)
            ...
            ...     # With connection timeout - wait up to 10 seconds for server
            ...     basket = client.stream_csp(subscribe=subscribe, connection_timeout=10)
        """
        try:
            import csp
        except ImportError:
            log.exception("Must have csp installed to use stream_csp")
            raise

        from .csp_stream import _create_stream_csp_graph

        if push_mode is None:
            push_mode = csp.PushMode.NON_COLLAPSING

        return _create_stream_csp_graph(self.config, connection_timeout)(subscribe, unsubscribe, data, push_mode)


class SyncGatewayClient(SyncGatewayClientMixin, BaseGatewayClient):
    """
    A synchronous (blocking) Gateway client.

    This client will expose synchronous methods to connect to the server's REST endpoints:

        - controls
        - last
        - lookup
        - next
        - send
        - stage (stage_add, stage_new, stage_remove, stage_clear, stage_release, stage_reject, stage_list, stage_lookup)
        - state

    These methods will depend on the configuration of the corresponding GatewayServer.

    Additionally, if the server is configured with WebSocket support, the following syncronous methods will be available:

        - stream
        - publish
        - subscribe
        - unsubscribe
    """


class AsyncGatewayClientMixin:
    @_raiseIfNotMounted
    async def controls(self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        if field in ("shutdown", "start", "stop"):
            return await self._postasync("{}/{}".format("controls", field), data=data, timeout=timeout)
        return await self._getasync("{}/{}".format("controls", field), timeout=timeout)

    @_raiseIfNotMounted
    async def last(self, field: str = "", timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        return await self._getasync("{}/{}".format("last", field), timeout=timeout)

    @_raiseIfNotMounted
    async def lookup(self, field: str, id: str, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        return await self._getasync("{}/{}/{}".format("lookup", field, id), timeout=timeout)

    @_raiseIfNotMounted
    async def next(self, field: str = "", timeout: float | None = None) -> ResponseType:
        return await self._getasync("{}/{}".format("next", field), timeout=timeout)

    @_raiseIfNotMounted
    async def send(self, field: str = "", data: Any = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        return await self._postasync("{}/{}".format("send", field), data=data, timeout=timeout)

    @_raiseIfNotMounted
    async def state(self, field: str = "", timeout: float = _DEFAULT_TIMEOUT, query: Query | None = None) -> ResponseType:
        params = None if query is None else {"query": query.model_dump_json()}
        return await self._getasync("{}/{}".format("state", field), timeout=timeout, params=params)

    @_raiseIfNotMounted
    async def stage(
        self,
        field: str,
        method: str = "list",
        data: Any = None,
        staging_ids: list[str] | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
    ) -> ResponseType:
        """Raw staging API — dispatches to the appropriate HTTP method."""
        params = self._stage_id_param(staging_ids)
        route = f"stage/{field}"
        if method == "add":
            return await self._postasync(route, params=params, data=data, timeout=timeout)
        elif method == "remove":
            return await self._deleteasync(route, params=params, data=data, timeout=timeout)
        elif method == "release":
            return await self._patchasync(route, params=params, timeout=timeout)
        elif method == "reject":
            return await self._postasync(f"{route}/reject", params=params, timeout=timeout)
        elif method == "list":
            if staging_ids and len(staging_ids) == 1:
                params = {"id": staging_ids[0]}
            return await self._getasync(route, params=params, timeout=timeout)
        elif method == "lookup":
            if staging_ids and len(staging_ids) == 1:
                params = {"id": staging_ids[0]}
            return await self._putasync(route, params=params, timeout=timeout)
        else:
            raise ValueError(f"Unknown stage method: {method}")

    async def stage_add(self, field: str, data: Any = None, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Add a struct to staging area(s)."""
        return await self.stage(field, method="add", data=data, staging_ids=staging_ids, timeout=timeout)

    async def stage_new(self, field: str, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Create a new empty staging area."""
        return await self.stage(field, method="add", data=None, staging_ids=None, timeout=timeout)

    async def stage_remove(
        self, field: str, data: Any = None, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT
    ) -> ResponseType:
        """Remove struct(s) from staging area(s)."""
        return await self.stage(field, method="remove", data=data, staging_ids=staging_ids, timeout=timeout)

    async def stage_clear(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Clear all structs from staging area(s) without releasing."""
        return await self.stage(field, method="remove", data=None, staging_ids=staging_ids, timeout=timeout)

    async def stage_release(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Release staged structs into the channel."""
        return await self.stage(field, method="release", staging_ids=staging_ids, timeout=timeout)

    async def stage_reject(self, field: str, staging_ids: list[str] | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Drop staged structs without releasing them."""
        return await self.stage(field, method="reject", staging_ids=staging_ids, timeout=timeout)

    async def stage_list(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """List active staging areas with their contents."""
        ids = [staging_id] if staging_id else None
        id_result = await self.stage(field, method="list", staging_ids=ids, timeout=timeout)
        if not id_result:
            return {}
        return await self.stage(field, method="lookup", staging_ids=None, timeout=timeout)

    async def stage_lookup(self, field: str, staging_id: str | None = None, timeout: float = _DEFAULT_TIMEOUT) -> ResponseType:
        """Look up contents of staging area(s)."""
        ids = [staging_id] if staging_id else None
        return await self.stage(field, method="lookup", staging_ids=ids, timeout=timeout)

    async def stream(self, channels: list[str | tuple[str, str]] | None = None, timeout: float | None = None):
        """Stream data from specified channels with optional key filtering for dict baskets.

        Establishes an asynchronous streaming connection to receive real-time updates from the specified channels.
        For dict basket channels, you can subscribe to specific keys by providing tuples of (channel, key).

        Args:
            channels: A list of channel names to subscribe to. For dict basket channels,
                    each entry can be either a string (channel name) or a tuple of
                    (channel_name, key) to subscribe only to a specific key in a dict basket.
            timeout: Optional timeout in seconds for receiving messages. If no message is received
                    within this time, asyncio.TimeoutError is raised. Useful for detecting dead
                    connections when the server sends regular heartbeats.

        Yields:
            Data messages received from the subscribed channels.

        Raises:
            asyncio.TimeoutError: If timeout is set and no message is received within the timeout period.
        """
        if timeout is None:
            async for data in self._streamAsync(channels=channels):
                yield data
        else:
            it = aiter(self._streamAsync(channels=channels))
            while True:
                try:
                    yield await wait_for(anext(it), timeout=timeout)
                except StopAsyncIteration:
                    break

    async def publish(self, field: str, data: dict[str, Any] | list[Any], key: str | None = None):
        """Publish data to a channel or specific key within a dict basket channel.

        This asynchronous method sends data to a specific channel. For dict basket channels,
        a key can be specified to send data to that specific key.

        Args:
            field: The channel name to publish to.
            data: The data to publish.
            key: For dict basket channels, the specific key to publish to. If None, publishes to the entire channel.
        """
        await self._publish(channel=field, data=data, key=key)

    async def subscribe(self, field: str, key: str | None = None):
        """Subscribe to a channel or specific key within a dict basket channel.

        This asynchronous method subscribes to data updates from a specific channel. For dict basket channels,
        a key can be specified to subscribe only to updates for that specific key.

        Args:
            field: The channel name to subscribe to.
            key: For dict basket channels, the specific key to subscribe to. If None, subscribes to the entire channel.
        """
        await self._subscribe(channel=field, key=key)

    async def unsubscribe(self, field: str, key: str | None = None):
        """Unsubscribe from a channel or specific key within a dict basket channel.

        This asynchronous method unsubscribes from data updates from a specific channel. For dict basket channels,
        a key can be specified to unsubscribe only from updates for that specific key.

        Args:
            field: The channel name to unsubscribe from.
            key: For dict basket channels, the specific key to unsubscribe from. If None, unsubscribes from the entire channel.
        """
        await self._unsubscribe(channel=field, key=key)


class AsyncGatewayClient(AsyncGatewayClientMixin, BaseGatewayClient):
    """
    An asynchronous Gateway client.

    This client will expose async methods:

        - controls
        - last
        - lookup
        - next
        - send
        - stage (stage_add, stage_new, stage_remove, stage_clear, stage_release, stage_reject, stage_list, stage_lookup)
        - state

    These methods will depend on the configuration of the corresponding GatewayServer.

    Additionally, if the server is configured with WebSocket support, the following asyncronous methods will be available:

        - stream
        - publish
        - subscribe
        - unsubscribe
    """


Client = SyncGatewayClient
AsyncClient = AsyncGatewayClient
GatewayClient = SyncGatewayClient

ClientConfig = GatewayClientConfig
ClientConfiguration = GatewayClientConfig
GatewayClientConfiguration = GatewayClientConfig
