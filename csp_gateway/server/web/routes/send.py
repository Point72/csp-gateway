import logging
from typing import Any, get_args, get_origin

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from csp_gateway.utils import NoProviderException
from csp_gateway.utils.struct.base import claim_lookup, incoming

from ..authorization import require
from ..utils import get_default_responses
from .shared import _validate_batch_size, get_fully_qualified_type_name, prepare_response, response_model_for

log = logging.getLogger(__name__)


__all__ = (
    "add_send_available_channels",
    "add_send_routes",
)


def add_send_routes(
    api_router: APIRouter,
    field: str,
    model: BaseModel | list[BaseModel] = None,
    subroute_key: Any = None,
    *,
    batch_size: int = 500,
    materialize: bool = True,
) -> None:
    _validate_batch_size(batch_size)
    if model and get_origin(model) is list:
        is_list_model = True
        base_model = get_args(model)[0]
        list_model = model
    else:
        is_list_model = False
        base_model = model
        list_model = list[model]

    # Get the fully qualified type name for the description
    fq_type_name = get_fully_qualified_type_name(model)

    if subroute_key:

        def send(key: subroute_key, data: incoming(list_model | base_model), request: Request) -> list_model:  # type: ignore[valid-type]
            """
            Send data to a dictionary basket channel, where `key` is the key of the dictionary basket.
            If such a key does not exist or is not mounted, this endpoint will raise a `404` error.
            """

            log.debug("send: %s", data)

            # Throw 404 if not a supported channel
            if not hasattr(request.app.gateway.channels, field):
                raise HTTPException(status_code=404, detail=f"Channel not found: {field}")

            if not isinstance(data, list):
                data = [data]
            require(request, "send", field, data)
            # Registered for lookup only if the send goes through; an id in use is a 409
            with claim_lookup(data):
                if len(data):
                    # send to the edge
                    try:
                        if is_list_model:
                            # send as a list
                            request.app.gateway.channels.send(
                                getattr(request.app.gateway.channels_model, field),
                                data,
                                key,
                            )
                        else:
                            # unroll and send individually
                            for datum in data:
                                request.app.gateway.channels.send(
                                    getattr(request.app.gateway.channels_model, field),
                                    datum,
                                    key,
                                )
                    except NoProviderException:
                        raise HTTPException(
                            status_code=404,
                            detail=f"Channel not found: {field}/{key}",
                        )

            # Emit the pydantic model back as it
            # will now have the `id` and `timestamp`
            return prepare_response(data, is_list_model=is_list_model, batch_size=batch_size, materialize=materialize)

        api_router.post(
            f"/{field}/{{key:path}}",
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field} by key",
            openapi_extra={"type_": fq_type_name} if fq_type_name else None,
        )(send)
        api_router.post(
            "/{}/{{key:path}}".format(field.replace("_", "-")),
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field} by key",
            include_in_schema=False,
        )(send)

        def send(data: incoming(dict[subroute_key, model]), request: Request) -> list_model:  # type: ignore[valid-type]
            log.debug("send: %s", data)

            # Throw 404 if not a supported channel
            if not hasattr(request.app.gateway.channels, field):
                raise HTTPException(status_code=404, detail=f"Channel not found: {field}")

            require(request, "send", field, [item for value in data.values() for item in (value if isinstance(value, list) else [value])])
            # Registered for lookup only if the send goes through; an id in use is a 409
            with claim_lookup(data):
                # send to the edge
                try:
                    # send as a list
                    request.app.gateway.channels.send(
                        getattr(request.app.gateway.channels_model, field),
                        data,
                    )
                except NoProviderException:
                    raise HTTPException(
                        status_code=404,
                        detail=f"Channel not found: {field}",
                    )

            # Emit the pydantic model back as it
            # will now have the `id` and `timestamp`
            return prepare_response(data, is_list_model=is_list_model, is_dict_basket=True, batch_size=batch_size, materialize=materialize)

        api_router.post(
            f"/{field}",
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field}",
            openapi_extra={"type_": fq_type_name} if fq_type_name else None,
        )(send)
        api_router.post(
            "/{}".format(field.replace("_", "-")),
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field}",
            include_in_schema=False,
        )(send)

    elif model:

        def send(data: incoming(list_model | base_model), request: Request) -> list_model:  # type: ignore[misc, valid-type]
            """
            Send data to a non-basket channel. This endpoint can accept either a single element, or a list of elements.
            A list of elements will be returned with `id` and `timestamp` fields assigned.
            Records may carry their own `id`; one already in lookup for another record is a `409`, and nothing is sent.
            """

            log.debug("send: %s", data)

            # Throw 404 if not a supported channel
            if not hasattr(request.app.gateway.channels, field):
                raise HTTPException(status_code=404, detail=f"Channel not found: {field}")

            if not isinstance(data, list):
                data = [data]
            require(request, "send", field, data)
            # Registered for lookup only if the send goes through; an id in use is a 409
            with claim_lookup(data):
                if len(data):
                    # send to the edge
                    try:
                        if is_list_model:
                            # send as a list
                            request.app.gateway.channels.send(
                                getattr(request.app.gateway.channels_model, field),
                                data,
                            )
                        else:
                            # unroll and send individually
                            for datum in data:
                                request.app.gateway.channels.send(
                                    getattr(request.app.gateway.channels_model, field),
                                    datum,
                                )
                    except NoProviderException:
                        raise HTTPException(
                            status_code=404,
                            detail=f"Channel not found: {field}",
                        )

            # Emit the pydantic model back as it
            # will now have the `id` and `timestamp`
            return prepare_response(data, is_list_model=is_list_model, batch_size=batch_size, materialize=materialize)

        api_router.post(
            f"/{field}",
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field}",
            openapi_extra={"type_": fq_type_name} if fq_type_name else None,
        )(send)
        api_router.post(
            "/{}".format(field.replace("_", "-")),
            responses=get_default_responses(),
            response_model=response_model_for(list_model),
            name=f"Send {field}",
            include_in_schema=False,
        )(send)


def add_send_available_channels(api_router: APIRouter, fields: set[str] | None = None) -> None:
    @api_router.get(
        "/",
        responses=get_default_responses(),
        response_model=list[str],
    )
    async def get_send(request: Request) -> list[str]:
        """
        This endpoint will return a list of string values of all available channels under the `/send` route.
        """
        return sorted(
            field + ("" if indexer is None else f"/{indexer.name if hasattr(indexer, 'name') else indexer}")
            for field, indexer in request.app.gateway.channels._send_channels
            if fields is None or field in fields
        )
