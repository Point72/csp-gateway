"""REST routes for the staging API.

Exposes endpoints under ``/api/v1/stage/`` for managing staged structs
on channels that have staging enabled.

See docs/wiki/Staging.md for the full API specification.
"""

import json
import logging
from typing import Annotated, get_args, get_origin

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel

from csp_gateway.utils import NoProviderException
from csp_gateway.utils.struct.base import claim_lookup, incoming

from ..authorization import require
from ..utils import get_default_responses
from .shared import _dump_records

log = logging.getLogger(__name__)

__all__ = (
    "add_stage_available_channels",
    "add_stage_routes",
)


def _serialize_staging_result(result: dict[str, list]) -> Response:
    """Serialize a staging result dict (staging_id -> list of structs) to JSON Response."""
    content = b",".join(json.dumps(sid).encode() + b":" + _dump_records(items) for sid, items in result.items())
    return Response(
        content=b"{" + content + b"}",
        media_type="application/json",
    )


def add_stage_routes(
    api_router: APIRouter,
    field: str,
    model: BaseModel | list[BaseModel] = None,
) -> None:
    """Mount REST routes for staging on a single channel ``field``."""
    # A channel of lists stages its records one by one, so its body is one record or a list of them.
    body = (get_args(model)[0] | model | None) if get_origin(model) is list else (model | None)

    def _each(data) -> list:
        """The records of a body: itself, or those of a list. No body is one absent record, and an empty list is refused."""
        if isinstance(data, list):
            if not data:
                raise HTTPException(status_code=400, detail="An empty list names no struct: send a struct, a list of them, or no body")
            return data
        return [data]

    # POST /stage/<channel> — stage_add
    def stage_add(
        request: Request,
        id: str | None = Query(None, description="Comma-separated staging IDs to add to"),
        # In `Annotated` rather than as the default, which would drop `incoming`'s validator
        data: Annotated[incoming(body), Body()] = None,
    ):
        """Add a struct to staging area(s).

        Items without a non-null, hashable id are rejected with HTTP 400.

        - Empty body, no id: create a new empty staging
        - Body with struct, no id: add to latest staging or create new
        - Body with struct, id=<ids>: add to specified staging(s)
        """
        require(request, "stage", field, _each(data))
        try:
            staging_ids = _parse_staging_ids(id)
            owner = _owner(request, field)
            # Registered for lookup only if staged; an id in use is a 409
            if isinstance(data, list):
                # Each is checked before any is staged, so that a list is staged whole or not at all
                for struct in data:
                    request.app.gateway.channels.stage_check(field, struct)
            with claim_lookup(data):
                affected = []
                for struct in _each(data):
                    staged = request.app.gateway.channels.stage_add(
                        field, struct=struct, staging_ids=staging_ids, owner=owner, principal=_principal_id(request)
                    )
                    affected.extend(staging_id for staging_id in staged if staging_id not in affected)
            # Return the affected stagings with their contents
            result = request.app.gateway.channels.stage_lookup(field, owner=owner)
            filtered = {sid: result.get(sid, []) for sid in affected}
            return _serialize_staging_result(filtered)
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")
        except (ValueError, KeyError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    api_router.post(
        f"/{field}",
        responses=get_default_responses(),
        name=f"Stage Add {field}",
        description=f"Add struct(s) to staging for channel `{field}`.",
    )(stage_add)

    if "_" in field:
        api_router.post(
            f"/{field.replace('_', '-')}",
            responses=get_default_responses(),
            include_in_schema=False,
        )(stage_add)

    # DELETE /stage/<channel> — stage_remove
    def stage_remove(
        request: Request,
        id: str | None = Query(None, description="Comma-separated staging IDs to remove from"),
        # Names a staged record by its id, so it is never registered for lookup
        data: Annotated[incoming(body), Body()] = None,
    ):
        """Remove struct(s) from staging area(s).

        - Empty body, no id: clear latest staging
        - Empty body, id=: clear all stagings
        - Empty body, id=<id>: clear structs from specific staging
        - Body with struct, no id: remove struct from latest staging containing it
        - Body with struct, id=: remove struct from all stagings
        - Body with struct, id=<id>: remove struct from specific staging
        """
        try:
            staging_ids = _parse_staging_ids(id)
            owner = _owner(request, field)
            affected = []
            for struct in _each(data):
                removed = request.app.gateway.channels.stage_remove(
                    field,
                    struct=struct,
                    staging_ids=staging_ids,
                    owner=owner,
                    principal=_principal_id(request),
                    check=_removal_check(request, field),
                )
                affected.extend(staging_id for staging_id in removed if staging_id not in affected)
            # Return affected staging IDs mapped to their remaining contents
            result = request.app.gateway.channels.stage_lookup(field, owner=owner)
            filtered = {sid: result.get(sid, []) for sid in affected}
            return _serialize_staging_result(filtered)
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")
        except (ValueError, KeyError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    api_router.delete(
        f"/{field}",
        responses=get_default_responses(),
        name=f"Stage Remove {field}",
        description=f"Remove struct(s) from staging for channel `{field}`.",
    )(stage_remove)

    if "_" in field:
        api_router.delete(
            f"/{field.replace('_', '-')}",
            responses=get_default_responses(),
            include_in_schema=False,
        )(stage_remove)

    # PATCH /stage/<channel> — stage_release
    def stage_release(
        request: Request,
        id: str | None = Query(None, description="Comma-separated staging IDs to release"),
    ):
        """Release staged structs into the channel.

        - No id: release all stagings
        - id=<ids>: release specific staging(s)
        """
        try:
            staging_ids = _parse_staging_ids(id)
            released = request.app.gateway.channels.stage_release(
                field,
                staging_ids=staging_ids,
                owner=_owner(request, field),
                principal=_principal_id(request),
                check=_approval_check(request, field),
            )
            return _serialize_staging_result(released)
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")
        except (ValueError, KeyError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    api_router.patch(
        f"/{field}",
        responses=get_default_responses(),
        name=f"Stage Release {field}",
        description=f"Release staged structs into channel `{field}`.",
    )(stage_release)

    if "_" in field:
        api_router.patch(
            f"/{field.replace('_', '-')}",
            responses=get_default_responses(),
            include_in_schema=False,
        )(stage_release)

    # POST /stage/<channel>/reject — stage_reject
    def stage_reject(
        request: Request,
        id: str | None = Query(None, description="Comma-separated staging IDs to reject"),
    ):
        """Drop staged structs without releasing them.

        - No id: reject all stagings
        - id=<ids>: reject specific staging(s)
        """
        try:
            staging_ids = _parse_staging_ids(id)
            rejected = request.app.gateway.channels.stage_reject(
                field,
                staging_ids=staging_ids,
                owner=_owner(request, field),
                principal=_principal_id(request),
                check=_approval_check(request, field),
            )
            return _serialize_staging_result(rejected)
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")
        except (ValueError, KeyError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    api_router.post(
        f"/{field}/reject",
        responses=get_default_responses(),
        name=f"Stage Reject {field}",
        description=f"Drop staged structs for channel `{field}` without releasing them.",
    )(stage_reject)

    if "_" in field:
        api_router.post(
            f"/{field.replace('_', '-')}/reject",
            responses=get_default_responses(),
            include_in_schema=False,
        )(stage_reject)

    # GET /stage/<channel> — stage_list
    def stage_list(
        request: Request,
        id: str | None = Query(None, description="Specific staging ID to check"),
    ) -> list[str]:
        """List staging IDs for a channel.

        - No id: list all staging IDs
        - id=<id>: check if specific staging exists
        """
        require(request, "read", field)
        try:
            return request.app.gateway.channels.stage_list(field, staging_id=id, owner=_owner(request, field))
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")

    api_router.get(
        f"/{field}",
        responses=get_default_responses(),
        response_model=list[str],
        name=f"Stage List {field}",
        description=f"List staging IDs for channel `{field}`.",
    )(stage_list)

    if "_" in field:
        api_router.get(
            f"/{field.replace('_', '-')}",
            responses=get_default_responses(),
            response_model=list[str],
            include_in_schema=False,
        )(stage_list)

    # PUT /stage/<channel> — stage_lookup
    def stage_lookup(
        request: Request,
        id: str | None = Query(None, description="Specific staging ID to look up"),
    ):
        """Look up contents of staging area(s).

        - No id: list all staging contents
        - id=<id>: list contents of specific staging
        """
        require(request, "read", field)
        try:
            result = request.app.gateway.channels.stage_lookup(field, staging_id=id, owner=_owner(request, field))
            return _serialize_staging_result(result)
        except NoProviderException:
            raise HTTPException(status_code=404, detail=f"Staging not enabled for channel: {field}")

    api_router.put(
        f"/{field}",
        responses=get_default_responses(),
        name=f"Stage Lookup {field}",
        description=f"Look up staged contents for channel `{field}`.",
    )(stage_lookup)

    if "_" in field:
        api_router.put(
            f"/{field.replace('_', '-')}",
            responses=get_default_responses(),
            include_in_schema=False,
        )(stage_lookup)


def add_stage_available_channels(
    api_router: APIRouter,
    fields: set[str] | None = None,
) -> None:
    """Mount the top-level GET /stage/ route listing all staged channels."""

    @api_router.get(
        "/",
        responses=get_default_responses(),
        response_model=list[str],
    )
    async def get_staged_channels(request: Request) -> list[str]:
        """Return the list of all channels with staging enabled."""
        all_staged = request.app.gateway.channels.staged_channels()
        if fields is not None:
            return sorted(name for name in all_staged if name in fields)
        return sorted(all_staged)


def _owner(request: Request, field: str):
    """The owner to scope this request's staging calls to (see `Stage(owner=...)`); `403` if the request lacks the identity needed."""
    try:
        return request.app.gateway.channels.stage_owner(field, getattr(request.state, "identity", None))
    except PermissionError as e:
        raise HTTPException(status_code=403, detail=str(e))


def _principal_id(request: Request) -> str:
    """The id of the request's principal, or empty without `MountPrincipalMiddleware`."""
    principal = getattr(request.state, "principal", None)
    return principal.id if principal is not None else ""


def _approval_check(request: Request, field: str):
    """A `check` for releasing or rejecting: the caller needs `approve` for each record, and also
    `approve_own` for each record it staged. With nothing selected, `approve` is asked once."""
    principal = _principal_id(request)

    def check(records: list) -> None:
        for item, submitter in records or [(None, "")]:
            require(request, "approve", field, [item])
            if principal and submitter == principal:
                require(request, "approve_own", field, [item])

    return check


def _removal_check(request: Request, field: str):
    """A `check` for removing: the caller needs `stage` for each record it staged, and `approve` for each
    of the rest, since removing those rejects them. With nothing removed, `approve` is asked once."""
    principal = _principal_id(request)

    def check(records: list) -> None:
        for item, submitter in records or [(None, "")]:
            require(request, "stage" if principal and submitter == principal else "approve", field, [item])

    return check


def _parse_staging_ids(id_param: str | None) -> list[str] | None:
    """Parse the comma-separated id query parameter.

    Returns:
    - None if id_param is None (not provided)
    - [] if id_param is empty string
    - list of IDs otherwise
    """
    if id_param is None:
        return None
    if id_param == "":
        return []
    return [s.strip() for s in id_param.split(",") if s.strip()]
