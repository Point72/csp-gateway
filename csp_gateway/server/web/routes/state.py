from bisect import bisect_left
from inspect import cleandoc
from typing import Any, get_origin

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from csp_gateway.server import ChannelSelection
from csp_gateway.server.gateway.csp import state as state_module
from csp_gateway.server.gateway.csp.channels import Channels
from csp_gateway.server.gateway.csp.state import _EncodedRows
from csp_gateway.utils import NoProviderException, Query, query_json

from ..authorization import require
from ..utils import get_default_responses
from .shared import _validate_batch_size, get_fully_qualified_type_name, prepare_response, response_model_for

__all__ = (
    "add_state_available_channels",
    "add_state_routes",
)


def _state_response(channels: Any, field: str, key: Any, query: Query | None, batch_size: int, materialize: bool) -> Response:
    """``prepare_response(channels.query(field, key, query=query), ...)``, from the state's encoded rows where it keeps them
    (with the row cache on, for channels whose ``query`` is ``Channels.query``): only the rows not held yet are encoded."""
    if not (state_module._USE_ROW_CACHE and getattr(type(channels), "query", None) is Channels.query):
        rows = channels.query(field, query=query) if key is None else channels.query(field, key, query=query)
    else:
        # What Channels.query does, asking the state for encoded rows first
        state = channels.state(field=field, indexer=key)
        rows = state._query_encoded(query) if hasattr(state, "_query_encoded") else None
        if rows is None:
            rows = state.query(query) if state else []
    if not isinstance(rows, _EncodedRows):
        return prepare_response(rows, is_list_model=True, batch_size=batch_size, materialize=materialize)

    snapshot, missing, records = rows
    if materialize:
        state_module._fill_rows(snapshot, missing, records)
        return Response(content=snapshot.assemble(prefix=b"[", suffix=b"]"), media_type="application/json")

    def encode():
        yield b"["
        filled = 0
        for start in range(0, len(snapshot), batch_size):
            end = bisect_left(missing, start + batch_size, filled)
            state_module._fill_rows(snapshot, missing[filled:end], records[filled:end])
            filled = end
            yield snapshot.assemble(start, start + batch_size, b"," if start else b"")
        yield b"]"

    return StreamingResponse(encode(), media_type="application/json")


def add_state_routes(
    api_router: APIRouter,
    field: str = "",
    model: BaseModel | list[BaseModel] = None,
    subroute_key: Any = None,
    keyby: tuple[str, ...] = (),
    indexer: str | int | None = None,
    *,
    batch_size: int = 500,
    materialize: bool = True,
    channel: str | None = None,
) -> None:
    """Mount REST routes for a single state ``field``.

    The state mechanism is now name-based; there is no implicit ``s_`` prefix.
    Routes are exposed at ``/state/<field>`` (and a variant with ``_``
    replaced by ``-`` for URL friendliness).

    ``keyby`` / ``indexer`` are surfaced in the route description so the
    accumulation semantics are visible in the OpenAPI schema.
    """
    _validate_batch_size(batch_size)
    state_module._serve_states()
    if model and get_origin(model) is list:
        list_model = model
    else:
        list_model = list[model]

    fq_type_name = get_fully_qualified_type_name(model)

    keyby_lines = []
    if keyby:
        keyby_lines.append("**Keyed by:** ``{}``".format(", ".join(repr(k) for k in keyby)))
    if indexer is not None:
        keyby_lines.append(f"**Indexer:** ``{indexer!r}``")
    keyby_prefix = ("\n\n".join(keyby_lines) + "\n\n") if keyby_lines else ""

    if subroute_key:
        query_dependency = query_json()

        def get_state(key: str, query: Query | None = query_dependency, request: Request = None) -> list_model:  # type: ignore[valid-type]
            """
            Get state value on a dictionary basket channel, where `key` is the key of the dictionary basket.
            If such a key does not exist or is not mounted, this endpoint will raise a `404` error.

            States may be queried by certain conditions. See `/state/<field>` for query examples.
            """
            require(request, "read", channel or field)
            try:
                return _state_response(request.app.gateway.channels, field, key, query, batch_size, materialize)
            except NoProviderException:
                raise HTTPException(
                    status_code=404,
                    detail=f"State not found: {field}/{key}",
                )

        api_router.get(
            f"/{field}/{{key:path}}",
            responses=get_default_responses(),
            response_model=response_model_for(list_model),  # type: ignore[valid-type]
            name=f"Get State {field} by key",
            description=keyby_prefix + cleandoc(get_state.__doc__ or ""),
            openapi_extra={"type_": fq_type_name} if fq_type_name else None,
        )(get_state)

        if "_" in field:
            api_router.get(
                "/{}/{{key:path}}".format(field.replace("_", "-")),
                responses=get_default_responses(),
                response_model=response_model_for(list_model),  # type: ignore[valid-type]
                include_in_schema=False,
            )(get_state)

    if model:
        query_dependency = query_json()

        def get_state(query: Query | None = query_dependency, request: Request = None) -> list_model:  # type: ignore[misc, valid-type]
            """Get state value on a non-dict basket channel. This endpoint will flatten the state structure and return a list of the elements.
            Query parameters may be provided to perform server-side filtering and other functionality on the state object.

            States may be queried by certain conditions. Currently only filtering is supported. Filters can be used to evaluate
            objects in state and compare them to either scalar values or other attributes on the object. Here are some simple examples
            using the demo application provided with `csp-gateway`:

            ```
            # Filter only records where `record.x` == 5
            api/v1/state/example_with_state?query={"filters":[{"attr":"x","by":{"value":5,"where":"=="}}]}

            # Filter only records where `record.x` < 10
            /api/v1/state/example_with_state?query={"filters":[{"attr":"x","by":{"value":10,"where":"<"}}]}

            # Filter only records where `record.timestamp` < "2023-03-30T14:45:26.394000"
            /api/v1/state/example_with_state?query={"filters":[{"attr":"timestamp","by":{"when":"2023-03-30T14:45:26.394000","where":"<"}}]}

            # Filter only records where `record.id` < `record.y`
            /api/v1/state/example_with_state?query={"filters":[{"attr":"id","by":{"attr":"y","where":"<"}}]}

            # Filter only records where `record.x` < 50 and `record.x` >= 30
            /api/v1/state/example_with_state?query={"filters":[{"attr":"x","by":{"value":50,"where":"<"}},{"attr":"x","by":{"value":30,"where":">="}}]}
            ```
            """
            require(request, "read", channel or field)
            try:
                return _state_response(request.app.gateway.channels, field, None, query, batch_size, materialize)
            except NoProviderException:
                raise HTTPException(
                    status_code=404,
                    detail=f"State not found: {field}",
                )

        api_router.get(
            f"/{field}",
            responses=get_default_responses(),
            response_model=response_model_for(list_model),  # type: ignore[valid-type]
            name=f"Get State {field}",
            description=keyby_prefix + cleandoc(get_state.__doc__ or ""),
            openapi_extra={"type_": fq_type_name} if fq_type_name else None,
        )(get_state)

        if "_" in field:
            api_router.get(
                "/{}".format(field.replace("_", "-")),
                responses=get_default_responses(),
                response_model=response_model_for(list_model),  # type: ignore[valid-type]
                include_in_schema=False,
            )(get_state)


def add_state_available_channels(
    api_router: APIRouter,
    fields: set[str] | None = None,
) -> None:
    @api_router.get(
        "/",
        responses=get_default_responses(),
        response_model=list[str],
    )
    async def get_state(request: Request) -> list[str]:
        """
        Return the list of all available state names under the `/state` route.

        Note: This endpoint does not support filtering.
        """
        return sorted(
            name for name in ChannelSelection().select_from(request.app.gateway.channels, state_channels=True) if fields is None or name in fields
        )
