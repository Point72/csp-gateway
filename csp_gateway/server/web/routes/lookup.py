from typing import Annotated, Any, get_args, get_origin

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from csp_gateway.server import ChannelSelection
from csp_gateway.utils.struct import GatewayLookupMixin, global_lookup

from ..authorization import ALL_CHANNELS, require
from ..utils import get_default_responses
from .shared import _validate_batch_size, get_fully_qualified_type_name, prepare_response, response_model_for

__all__ = (
    "add_lookup_available_channels",
    "add_lookup_routes",
)


def add_lookup_routes(
    api_router: APIRouter,
    field: str,
    model: BaseModel | list[BaseModel],
    *,
    batch_size: int = 500,
    materialize: bool = True,
    identified: bool = False,
) -> bool:
    """Mount the lookup routes for `field`, returning False without mounting them if its records cannot be looked up.

    `identified` is whether the channel declares an `Identity`, by which its records are registered as they tick.
    """
    _validate_batch_size(batch_size)
    if model and get_origin(model) is list:
        model = get_args(model)[0]
    # The type the records are registered under: `model` itself, less what makes pydantic read it.
    record_type = get_args(model)[0] if get_origin(model) is Annotated else model
    # Only records with the lookup mixin register themselves for lookup, so any other needs the channel to say what its id is
    if not (isinstance(record_type, type) and (identified or issubclass(record_type, GatewayLookupMixin))):
        return False
    own_lookup = issubclass(record_type, GatewayLookupMixin)

    # Get the fully qualified type name for the description
    fq_type_name = get_fully_qualified_type_name(model)

    def lookup(id: str, request: Request) -> list[model]:  # type: ignore[misc, valid-type]
        """
        This endpoint lets you lookup a record of this channel's type by its `id`: the one generated for a
        GatewayStruct, or the one the channel's `Identity` declares.
        """
        # Throw 404 if not a supported channel
        if not hasattr(request.app.gateway.channels, field):
            raise HTTPException(status_code=404, detail=f"Channel not found: {field}")
        # Records are looked up by type, so one may come from any channel of that type, or from staging
        require(request, "read", ALL_CHANNELS)

        # lookup by id: a GatewayStruct's own way, or by the type the channel's records are registered under
        res = model.lookup(id) if own_lookup else global_lookup(id, record_type)

        return prepare_response(res, is_list_model=False, batch_size=batch_size, materialize=materialize)

    api_router.get(
        f"/{field}/{{id:path}}",
        responses=get_default_responses(),
        response_model=response_model_for(list[model]),
        name=f"Lookup {field}",
        openapi_extra={"type_": fq_type_name} if fq_type_name else None,
    )(lookup)

    api_router.get(
        "/{}/{{id:path}}".format(field.replace("_", "-")),
        responses=get_default_responses(),
        response_model=response_model_for(list[model]),
        include_in_schema=False,
    )(lookup)
    return True


def add_lookup_available_channels(api_router: APIRouter, fields: set[str] | None = None, *, batch_size: int = 500, materialize: bool = True) -> None:
    _validate_batch_size(batch_size)

    @api_router.get(
        "/",
        responses=get_default_responses(),
        response_model=list[str],
    )
    async def get_lookup(request: Request) -> list[str]:
        """
        This endpoint will return a list of string values of all available channels under the `/lookup` route.
        """
        return sorted(ChannelSelection().select_from(request.app.gateway.channels) if fields is None else fields)

    @api_router.get(
        "/id/{id:path}",
        responses=get_default_responses(),
    )
    def get_lookup_by_id(id: str, request: Request) -> Any:
        """
        This endpoint lets you lookup any record by its `id`, whichever channel it belongs to.
        Returns the record if found, otherwise returns 404.
        """
        # The record could belong to any channel
        require(request, "read", ALL_CHANNELS)
        result = global_lookup(id)
        if result is None:
            raise HTTPException(status_code=404, detail=f"No GatewayStruct found with id: {id}")
        return prepare_response(result, is_list_model=False, batch_size=batch_size, materialize=materialize)
