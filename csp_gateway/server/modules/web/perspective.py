from collections import OrderedDict
from collections.abc import Container, Iterable
from datetime import timedelta
from hashlib import sha256
from logging import getLogger
from typing import (
    TYPE_CHECKING,
    Any,
    Literal,
    TypeVar,
)
from urllib.parse import parse_qs

import csp
import meteorjson
from csp import ts
from fastapi import APIRouter, HTTPException, Request, Response, WebSocket
from fastapi.exceptions import WebSocketException
from perspective import Client, PerspectiveError, Server, Table, validate as psp_validate
from perspective.handlers.starlette import PerspectiveStarletteHandler
from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator
from starlette.status import WS_1008_POLICY_VIOLATION
from starlette.websockets import WebSocketDisconnect
from typing_extensions import TypeAliasType

from csp_gateway.server import ChannelSelection, GatewayChannels, GatewayModule
from csp_gateway.server.gateway.csp.transforms import EngineTransform
from csp_gateway.server.web import GatewayWebApp, get_default_responses
from csp_gateway.server.web.authorization import ALL_CHANNELS, authorize
from csp_gateway.utils import PickleableQueue, get_origin, get_thread
from csp_gateway.utils.struct.psp import PspArrowEncoder, PspEncoder
from csp_gateway.utils.struct.psp_rows import PspRowsEncoder, row_fields
from csp_gateway.utils.struct.psp_transforms import PerspectiveTransform

if TYPE_CHECKING:
    from csp_gateway.server.web.spaday_ui import GatewayUI

__all__ = (
    "MountPerspectiveTables",
    "TableConfig",
)

T = TypeVar("T")

log = getLogger(__name__)

_MAX_LAYOUT_DOWNLOAD_BYTES = 16 * 1024 * 1024
_MAX_SHARED_LAYOUT_BYTES = 1024 * 1024
_MAX_SHARED_LAYOUTS = 1000


ChannelGroups = dict[str, list[tuple[PspEncoder, list[str]]]]


def _encoder_for(row_type: type, excluded_columns: Any, transform: PerspectiveTransform | None = None) -> PspEncoder:
    """The encoder of a channel's records: its transform's, else the one its row type gives."""
    if transform is not None:
        return transform.encoder(row_type, excluded_columns)
    if isinstance(row_type, type) and issubclass(row_type, BaseModel):
        return PspArrowEncoder(row_type, excluded_columns)
    if row_fields(row_type) is None:
        raise TypeError(
            f"{row_type!r} is not a pydantic model, dataclass, csp.Struct or msgspec.Struct, so its Perspective columns "
            "have to be declared: annotate the channel as Annotated[ts[...], PerspectiveTransforms.columns(...)]"
        )
    return PspRowsEncoder(row_type, excluded_columns)


def apply_batch(batch: dict[str, list], channel_groups: ChannelGroups, table_insts: dict[str, Table], partial: Container[str] = ()) -> None:
    """Encode each channel's batch once per encoder, and update every table that encoder feeds.

    An encoder feeding one of the `partial` tables leaves out the columns the batch's first record leaves unset.
    A batch that cannot be encoded, or a table whose update fails, is logged and passed over, so the other tables still get the batch.
    """
    for channel, items in batch.items():
        for encoder, table_names in channel_groups[channel]:
            try:
                payload = encoder.encode_ipc(items, any(table_name in partial for table_name in table_names))
            except Exception:
                log.exception(f"Error encoding channel {channel!r} for perspective tables {table_names}")
                continue
            for table_name in table_names:
                try:
                    table_insts[table_name].update(payload)
                except Exception:
                    log.exception(f"Error updating perspective table {table_name!r} from channel {channel!r}")


def pull_data_thread(queue: PickleableQueue, channel_groups: ChannelGroups, table_insts: dict[str, Table], partial: Container[str] = ()):
    while True:
        try:
            apply_batch(queue.get(), channel_groups, table_insts, partial)
        except KeyboardInterrupt:
            raise
        except Exception:
            log.exception("Error processing perspective")


ExcludedColumns = TypeAliasType("ExcludedColumns", "set[str] | dict[str, bool | ExcludedColumns]")

ListFlatten = Literal["cartesian", "zip", "stringify", "stringify_formatted"]
MapFlatten = Literal["pivot", "stringify", "stringify_formatted"]

ViewConfig = dict[str, Any]


class TableConfig(BaseModel):
    """Configuration for a perspective table. When channel is omitted, defaults to using the table name as the channel."""

    channel: str | None = Field(None, description="The source channel name. Defaults to the table name if omitted.")
    limit: int | None = Field(None, description="Row limit for this table.")
    index: str | list[str] | None = Field(None, description="Index field for this table, or a list of fields for a composite index.")
    architecture: Literal["server", "client-server"] | None = Field(
        None, description="Perspective data architecture for this table. Defaults to its `architectures` entry, then `default_architecture`."
    )
    excluded_columns: ExcludedColumns | None = Field(None, description="Columns to exclude from the schema.")
    list_flatten: ListFlatten = Field(
        "cartesian",
        description=("How Perspective flattens list columns."),
    )
    map_flatten: MapFlatten = Field(
        "stringify_formatted",
        description=("How Perspective shows dict fields sent as Arrow maps."),
    )


# Backwards compat alias
AdditionalTableConfig = TableConfig


def migrate_perspective_layout(layout: str) -> str:
    """Upgrade a saved workspace layout, panels included, to the installed Perspective's schema.

    Delegates to spaday-perspective's `migrate_layout`, which runs Perspective's own migration, keeps
    the keys spaday adds, and treats a current-shape layout without a `version` as written by the
    installed release. Its warnings, about information it dropped or approximated, are Python
    warnings and are left as they are. Anything unparseable, or that Perspective cannot migrate, is
    returned untouched so this is safe to apply to every configured layout on every startup.
    """
    from spaday_perspective import migrate_layout

    try:
        return migrate_layout(layout)
    except (PerspectiveError, TypeError, ValueError) as exc:
        log.warning(f"Could not migrate a Perspective layout, leaving it as is: {exc}")
        return layout


def _is_channel_selection_input(v) -> bool:
    """Detect whether a raw input value looks like a ChannelSelection (old-style tables field)."""
    if v is None or isinstance(v, list):
        return True
    if isinstance(v, ChannelSelection):
        return True
    if isinstance(v, dict):
        keys = set(v.keys())
        # Empty dict is ambiguous — treat as empty TableConfig dict (new-style)
        if len(keys) == 0:
            return False
        if keys <= {"include", "exclude"}:
            # Verify values aren't TableConfig-like dicts (handles edge case of channel named "include"/"exclude")
            for val in v.values():
                if isinstance(val, (dict, TableConfig)):
                    return False
            return True
    return False


class MountPerspectiveTables(GatewayModule):
    requires: ChannelSelection | None = []

    tables: dict[str, TableConfig] = Field(
        default={},
        description=(
            "Dictionary mapping table name to a TableConfig. Each entry configures a perspective table. "
            "If 'channel' is omitted in the config, the table name is used as the channel name. "
            "If 'channel' is set to a different name, an additional table is created mirroring that channel's data. "
            "Tables entries whose channel matches their name override per-table settings from legacy fields "
            "(limits, indexes, etc.). For backwards compatibility, this field also accepts a ChannelSelection "
            "(list or dict with include/exclude keys) which will be moved to 'channel_selection'."
        ),
    )
    channel_selection: ChannelSelection = Field(
        default_factory=ChannelSelection,
        description="Controls which channels are auto-discovered as perspective tables. "
        "Channels not explicitly listed in 'tables' will use defaults. "
        "This is the successor to the old 'tables' field when it was a ChannelSelection.",
    )
    _unused_tables: list[str] | None = PrivateAttr(default_factory=list)

    server_views: dict[str, ViewConfig] | None = Field(
        default_factory=dict, description="Optional dict mapping new table name to a dict with table and view information"
    )

    # Legacy per-table config fields (still functional; tables entries take precedence)
    limits: dict[str, int] = Field(
        description="Dict mapping table name to [perspective limit](https://perspective-dev.github.io/guide/explanation/table/options.html)",
        default={},
    )
    default_limit: int | None = Field(None, description="Default limit for all tables, i.e. 1000")
    indexes: dict[str, str | list[str] | None] = Field(
        description="Dict mapping table name to [perspective index](https://perspective-dev.github.io/guide/explanation/table/options.html). A list of fields makes a composite index.",
        default={},
    )
    default_index: str | list[str] | None = Field(
        None, description="Default index field for all tables, i.e. 'id'. A list of fields makes a composite index."
    )
    null_unset_fields: bool = Field(
        False,
        description="Write the fields a record leaves unset to an indexed table as null. By default each batch "
        "of updates is sent without the fields its first record leaves unset, so that a row keeps its values for them.",
    )
    architectures: dict[str, Literal["server", "client-server"]] = Field(
        description="Dict mapping table name to [perspective data architecture](https://perspective-dev.github.io/guide/explanation/architecture.html), default is client-server",
        default={},
    )
    default_architecture: Literal["server", "client-server"] = Field(
        "client-server",
        description="Default architecture for all tables, i.e. 'client-server'",
    )
    excluded_table_columns: dict[str, ExcludedColumns] = Field(
        default={},
        description=(
            "Dictionary from table name to columns (which are attributes on a GatewayStruct) to exclude from perspective. "
            "The columns to exclude can be specified as either be a set of column names or as a dictionary. If specified "
            "as a dictionary, the dictionary is a mapping from attribute name to sub-attributes to exclude. This is defined "
            "recursively so it can be used to exclude fields that are structs of structs."
        ),
    )

    layouts: dict[str, str] = Field(default={})
    default_layout: str | None = Field(
        None,
        description="Default layout to use for all tables if no specific layout is provided.",
    )
    default_layout_tables: list[str] = Field(
        default_factory=list,
        description="Tables the generated default layout shows, by table name and in this order. "
        "Empty means the first `default_layout_max_tables` tables in name order. Names that are not "
        "registered tables are ignored.",
    )
    default_layout_max_tables: int = Field(
        5,
        description="How many tables the generated default layout shows when `default_layout_tables` "
        "is not set. Every table is still available to add by hand; this only bounds the generated "
        "layout, whose tabs get narrower the more it holds.",
    )
    share_layouts: bool = Field(
        False,
        description="Adds a share button to the UI that stores the current layout on the server and puts its id "
        "in the page URL (`?layout=<id>`), so the link opens the same layout for any user. Shared layouts are held "
        "in memory and lost on restart; use `layouts` or the downloaded JSON to keep one.",
    )

    @field_validator("layouts")
    @classmethod
    def _migrate_layouts(cls, layouts: dict[str, str]) -> dict[str, str]:
        return {name: migrate_perspective_layout(layout) for name, layout in layouts.items()}

    update_interval: timedelta = Field(default=timedelta(seconds=2))
    perspective_field: str = Field(
        None,
        description="Optional field on the channels which has an instance of perspective.Server to use, "
        "such that it can also be used by other GatewayModules with custom table preparation logic.",
    )
    layouts_field: str = Field(
        None,
        description="Optional field on the channels which has a dictionary of layouts to use, "
        "such that it can also be used by other GatewayModules with custom table preparation logic.",
    )

    @model_validator(mode="before")
    @classmethod
    def _normalize_tables_input(cls, data):
        if not isinstance(data, dict):
            return data

        tables_input = data.get("tables")
        if _is_channel_selection_input(tables_input):
            # Old style: `tables` was a ChannelSelection — move to channel_selection
            # Only do this if channel_selection is not already explicitly provided
            if tables_input is not None and "channel_selection" not in data:
                data["channel_selection"] = tables_input
            data.pop("tables", None)

        # Merge deprecated additional_tables into tables
        additional = data.pop("additional_tables", None)
        if additional:
            tables = data.setdefault("tables", {})
            tables.update(additional)

        return data

    _route: str = "/perspective"
    _server: Server = PrivateAttr(default=None)
    _client: Client = PrivateAttr(default=None)

    _layouts: dict[str, str] = PrivateAttr(default={})
    _shared_layouts: OrderedDict[str, dict] = PrivateAttr(default_factory=OrderedDict)
    _encoders: dict[str, PspEncoder] = PrivateAttr(default_factory=dict)
    _channel_groups: ChannelGroups = PrivateAttr(default_factory=dict)
    _sources: dict[str, Any] = PrivateAttr(default_factory=dict)
    _partial_tables: set[str] = PrivateAttr(default_factory=set)
    _table_insts: dict[str, Table] = PrivateAttr(default={})

    _queue: PickleableQueue = PrivateAttr(default_factory=PickleableQueue)

    @field_validator("server_views", mode="after")
    def _validate_server_views(cls, v: dict[str, ViewConfig]) -> dict[str, ViewConfig]:
        for new_table_name, view_config in v.items():
            # Must specify table
            if "table" not in view_config:
                raise ValueError(f"View config for {new_table_name} must specify a base 'table' to create the view from.")
            # Must specify at least one view operation
            if len(view_config.keys()) == 1:
                raise ValueError(f"View config for {new_table_name} must specify at least one view operation in addition to the base 'table'.")
            try:
                psp_validate("view", {key: value for key, value in view_config.items() if key != "table"})
            except PerspectiveError as exc:
                raise ValueError(f"View config for {new_table_name} is not a valid Perspective view: {exc}") from exc
        return v

    def _get_effective_config(self, table_name: str) -> TableConfig:
        """Get effective config for a table, merging tables dict entry with legacy fields and defaults.

        Perspective takes an `index` or a `limit` for a table, never both. A `default_limit` or a
        `default_index` gives way to anything set for the table itself. Setting both on one table is
        passed through, for Perspective to reject.
        """
        config = self.tables.get(table_name)
        limit = config.limit if config and config.limit is not None else self.limits.get(table_name)
        index = config.index if config and config.index is not None else self.indexes.get(table_name)
        if index is None and limit is None and table_name not in self.indexes:
            index = self.default_index
        if index is None and limit is None:
            limit = self.default_limit
        return TableConfig(
            channel=config.channel if config else None,
            limit=limit,
            index=index,
            architecture=(config.architecture if config else None) or self.architectures.get(table_name, self.default_architecture),
            list_flatten=config.list_flatten if config else "cartesian",
            map_flatten=config.map_flatten if config else "stringify_formatted",
            excluded_columns=config.excluded_columns
            if config and config.excluded_columns is not None
            else self.excluded_table_columns.get(table_name),
        )

    def _source(self, channels: GatewayChannels, channel: str):
        """A channel's records as one time series: a dict basket flattened, lists unrolled, and its engine transforms applied."""
        if channel not in self._sources:
            edge = channels.get_channel(channel)
            if isinstance(edge, dict):
                if not edge:
                    raise ValueError(f"No keys defined for dict basket channel {channel}.")
                edge = csp.flatten([channels.get_channel(channel, key) for key in edge])
            for transform in [None, *type(channels).markers(channel, EngineTransform)]:
                if transform is not None:
                    edge = transform.apply(edge)
                if get_origin(edge.tstype.typ) is list:
                    edge = csp.unroll(edge)
            self._sources[channel] = edge
        return self._sources[channel]

    @staticmethod
    def _transform(channels: GatewayChannels, channel: str) -> PerspectiveTransform | None:
        """The Perspective transform a channel declares in its ``Annotated`` metadata, if any."""
        transforms = type(channels).markers(channel, PerspectiveTransform)
        if len(transforms) > 1:
            raise ValueError(f"Channel {channel!r} declares {len(transforms)} Perspective transforms, and a channel takes one.")
        return transforms[0] if transforms else None

    def _channel_encoder(self, channels: GatewayChannels, channel: str, excluded_columns: Any) -> PspEncoder:
        """The encoder for a table of a channel's records."""
        try:
            return _encoder_for(self._source(channels, channel).tstype.typ, excluded_columns, self._transform(channels, channel))
        except TypeError as error:
            raise TypeError(f"Channel {channel!r} cannot be shown in Perspective: {error}") from error

    @staticmethod
    def _table_metadata(channels: GatewayChannels, channel: str, encoder: PspEncoder) -> dict[str, Any]:
        """What Perspective is told of a channel's table: its encoder's `metadata`.

        A channel declared with ``Field(description=...)`` is described by that, as two channels can
        carry one struct type.
        """
        metadata = dict(encoder.metadata())
        field = type(channels).model_fields.get(channel)
        if field is not None and field.description:
            metadata["description"] = field.description
        return metadata

    def _log_table(self, table_name: str, source: str, encoder: PspEncoder | None = None) -> None:
        """Log a table's architecture and, for one fed by an encoder, the path its records take."""
        config = self._get_effective_config(table_name)
        line = f"Perspective table {table_name!r} from {source}: {config.architecture} architecture"
        if encoder is not None:
            line += f"; {encoder.cls.__name__} on the {encoder.describe()}"
        log.info(line)

    def _feed(self, channel: str, table_name: str, encoder: PspEncoder) -> None:
        """Record that `channel` feeds `table_name`, grouped with any other table sharing `encoder`."""
        self._encoders[table_name] = encoder
        groups = self._channel_groups.setdefault(channel, [])
        for group_encoder, table_names in groups:
            if group_encoder is encoder:
                table_names.append(table_name)
                return
        groups.append((encoder, [table_name]))

    def _connect_all_tables(self, channels: GatewayChannels) -> None:
        self._channel_groups.clear()
        self._partial_tables.clear()
        self._sources.clear()
        # Determine primary channels from channel_selection + server_views + tables entries without explicit channel
        selected_channels = set(self.channel_selection.select_from(channels)) | {_["table"] for _ in self.server_views.values()}
        for table_name, config in self.tables.items():
            channel = config.channel or table_name
            if channel == table_name:
                selected_channels.add(table_name)

        # Register primary tables (table_name == channel_name)
        for field in selected_channels:
            config = self._get_effective_config(field)
            encoder = self._channel_encoder(channels, field, config.excluded_columns)
            self.add_table(
                field,
                encoder,
                limit=config.limit,
                index=config.index,
                list_flatten=config.list_flatten,
                map_flatten=config.map_flatten,
                metadata=self._table_metadata(channels, field, encoder),
            )
            self._feed(field, field, encoder)
            self._log_table(field, f"channel {field!r}", encoder)

        self._add_server_views()

        # Register additional tables (tables entries where channel differs from table_name)
        for table_name, table_config in self.tables.items():
            channel = table_config.channel or table_name
            if channel == table_name:
                continue  # Already handled as a primary table above

            if channel not in self._encoders:
                raise ValueError(
                    f"Table '{table_name}' references channel '{channel}' which is not a registered table. "
                    f"Ensure '{channel}' is included in the channel selection or as a primary table."
                )
            config = self._get_effective_config(table_name)
            if config.excluded_columns is not None:
                encoder = self._channel_encoder(channels, channel, config.excluded_columns)
            else:
                encoder = self._encoders[channel]
            self.add_table(
                table_name,
                encoder,
                limit=config.limit,
                index=config.index,
                list_flatten=config.list_flatten,
                map_flatten=config.map_flatten,
                metadata=self._table_metadata(channels, channel, encoder),
            )
            self._feed(channel, table_name, encoder)
            self._log_table(table_name, f"channel {channel!r}", encoder)

        for channel in self._channel_groups:
            self.push_to_perspective(self._source(channels, channel), channel)

    def _add_server_views(self) -> None:
        """Create a table for each server-defined view, from its base table."""
        for new_table_name, view_config in self.server_views.items():
            # Copy: `self.server_views` is user configuration and is read again on a reconnect.
            view_config = dict(view_config)
            base_table_name = view_config.pop("table")
            base_table = self._client.open_table(base_table_name)
            view = base_table.view(**view_config)
            table = self._client.table(view, name=new_table_name)
            self._table_insts[new_table_name] = table
            self._log_table(new_table_name, f"a view of table {base_table_name!r}")
            if (
                view_config.get("group_by")
                and table.get_index() is None
                and self._get_effective_config(new_table_name).architecture == "client-server"
            ):
                log.warning(
                    f"Server view {new_table_name} has no index, so its client-server replicas will keep groups that "
                    "empty and add rows on updates. Set its group_rollup_mode to 'flat' (with no split_by), or its "
                    "architecture to 'server'."
                )

    def add_table(
        self,
        field: str,
        schema: "PspEncoder | dict",
        limit: int | None = None,
        index: str | list[str] | None = None,
        list_flatten: ListFlatten = "cartesian",
        map_flatten: MapFlatten = "stringify_formatted",
        metadata: dict[str, Any] | None = None,
    ):
        """Create a Perspective table, from an encoder or a Perspective schema.

        An encoder's table is created from its nested Arrow schema, so Perspective can check the
        index against the list columns here, at startup, rather than on the first update.

        `metadata` is Perspective's: a markdown `description` of the table, and one of each of its
        `columns` by name. It is fixed for the life of the table. A description of a column the table
        does not have is left out, as Perspective refuses it: which columns a list or a map gives
        depends on `list_flatten` and `map_flatten`.
        """
        if isinstance(schema, PspEncoder):
            schema = schema.empty_ipc()
        if metadata and metadata.get("columns"):
            probe = self._client.table(schema, list_flatten=list_flatten, map_flatten=map_flatten)
            columns = set(probe.columns())
            probe.delete()
            missing = sorted(set(metadata["columns"]) - columns)
            if missing:
                log.info(f"Perspective table {field!r} has no column {missing} to describe, leaving the description out")
            metadata = {**metadata, "columns": {name: column for name, column in metadata["columns"].items() if name in columns}}
        self._table_insts[field] = self._client.table(
            schema, limit, index, name=field, list_flatten=list_flatten, map_flatten=map_flatten, metadata=metadata
        )
        if index is not None and not self.null_unset_fields:
            self._partial_tables.add(field)
        else:
            self._partial_tables.discard(field)

    def connect(self, channels: GatewayChannels) -> None:
        if self.perspective_field:
            self._server = getattr(channels, self.perspective_field)
        else:
            self._server = Server()
        self._client = self._server.new_local_client()
        self._layouts = self.layouts.copy()
        if self.layouts_field:
            # Not reachable from the field validator, so migrate on the way in.
            self._layouts.update({name: migrate_perspective_layout(layout) for name, layout in getattr(channels, self.layouts_field).items()})
        self._connect_all_tables(channels)

        # Run perspective on background daemon threads
        self.run_perspective()

    @csp.node
    def push_to_perspective(  # type: ignore[no-untyped-def]
        self,
        timeseries: ts["T"],
        channel: str,
    ):
        with csp.alarms():
            alarm: ts[bool] = csp.alarm(bool)
        with csp.state():
            s_buffer = []

        with csp.start():
            csp.schedule_alarm(alarm, self.update_interval, True)

        if csp.ticked(timeseries):
            s_buffer.append(timeseries)

        if csp.ticked(alarm):
            if len(s_buffer) > 0:
                self._queue.put({channel: s_buffer})
                s_buffer = []
            csp.schedule_alarm(alarm, self.update_interval, True)

    def _get_tables(self) -> dict[str, dict[str, str]]:
        # Sorted: tables are registered from a set, so the hosted order varies between runs and
        # the generated layout would put panels in a different order on every restart.
        names = sorted(name for name in self._client.get_hosted_table_names() if name not in self._unused_tables)
        all_tables: dict[str, dict[str, str] | None] = {name: None for name in names}
        for table_name in all_tables:
            table = self._client.open_table(table_name)
            schema = table.schema()
            all_tables[table_name] = {col: schema[col] for col in table.columns()}
        return all_tables

    def _get_table_sizes(self) -> dict[str, int]:
        all_tables = {table_name: None for table_name in self._client.get_hosted_table_names()}
        for table_name in all_tables:
            table = self._client.open_table(table_name)
            all_tables[table_name] = table.size()
        return all_tables

    def _check_unused_tables(self, channels: GatewayChannels) -> None:
        for table, key in channels._null_ts:
            # NOTE: if only a single key is not bound, we consider the table
            # in-use since we flatten the keys
            # TODO: if all keys are unused, we could consider the table unused
            if key is not None or table in self._unused_tables:
                continue
            self._unused_tables.append(table)

    def rest(self, app: GatewayWebApp) -> None:
        # NOTE: We use an internal API here
        self._check_unused_tables(object.__getattribute__(app.gateway, "channels"))

        async def websocket_handler(websocket: WebSocket) -> None:
            # A Perspective client can open any table, so this needs `read` on every channel
            decision = authorize(websocket, "read", ALL_CHANNELS)
            if not decision.allowed:
                raise WebSocketException(code=WS_1008_POLICY_VIOLATION, reason=decision.reason)
            handler = PerspectiveStarletteHandler(perspective_server=self._server, websocket=websocket)
            try:
                await handler.run()
            except WebSocketDisconnect:
                # ignore
                ...

        # Get API Router
        api_router: APIRouter = app.get_router("api", self.api_version)

        # Mount the perspective websocket handler
        api_router.add_api_websocket_route(self._route, websocket_handler)

        # add route to fetch table names
        @api_router.get(
            "{}/{}".format(self._route, "tables"),
            responses=get_default_responses(),
            response_model=dict[str, dict[str, str]],
            tags=["Utility"],
        )
        async def get_perspective_table_names():
            """
            This endpoint exposes the served [perspective](https://github.com/perspective-dev/perspective) table names and schemas.

            It can be used for `perspective`-based dashboards to build interactive visualization,
            such as the one provided as an example for the `csp-gateway` project.
            Depending on your server's configuration, this might be available at [`/`](/)
            """
            return self._get_tables()

        # add route to fetch layouts
        @api_router.get(
            "{}/{}".format(self._route, "layouts"),
            responses=get_default_responses(),
            response_model=dict[str, str],
            tags=["Utility"],
        )
        async def get_perspective_layouts():
            """
            This endpoint exposes saved [perspective](https://github.com/perspective-dev/perspective) workspace layouts.
            These layouts can be configured server side to be provided to all clients.
            """
            return self._layouts

        @api_router.post("{}/{}".format(self._route, "download-layout"), include_in_schema=False)
        async def download_perspective_layout(request: Request) -> Response:
            try:
                content_length = int(request.headers.get("content-length", 0))
                if content_length > _MAX_LAYOUT_DOWNLOAD_BYTES:
                    raise HTTPException(status_code=413, detail="Layout is too large")
                body = bytearray()
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > _MAX_LAYOUT_DOWNLOAD_BYTES:
                        raise HTTPException(status_code=413, detail="Layout is too large")
                fields = parse_qs(body.decode("utf-8"), strict_parsing=True, max_num_fields=1)
                layout = fields["layout"][0]
                parsed = meteorjson.loads(layout)
                if not isinstance(parsed, dict) or not isinstance(parsed.get("layout"), dict) or not isinstance(parsed.get("panels"), dict):
                    raise TypeError
            except HTTPException:
                raise
            except (KeyError, TypeError, UnicodeDecodeError, ValueError, meteorjson.JSONDecodeError) as exc:
                raise HTTPException(status_code=400, detail="Invalid layout") from exc
            return Response(
                content=layout,
                media_type="application/json",
                headers={
                    "Cache-Control": "no-store",
                    "Content-Disposition": 'attachment; filename="layout.json"',
                    "X-Content-Type-Options": "nosniff",
                },
            )

        if self.share_layouts:

            @api_router.post("{}/{}".format(self._route, "shared-layouts"), include_in_schema=False)
            async def share_perspective_layout(request: Request) -> dict[str, str]:
                if int(request.headers.get("content-length", 0)) > _MAX_SHARED_LAYOUT_BYTES:
                    raise HTTPException(status_code=413, detail="Layout is too large")
                body = bytearray()
                async for chunk in request.stream():
                    body.extend(chunk)
                    if len(body) > _MAX_SHARED_LAYOUT_BYTES:
                        raise HTTPException(status_code=413, detail="Layout is too large")
                try:
                    layout = meteorjson.loads(body)
                except meteorjson.JSONDecodeError as exc:
                    raise HTTPException(status_code=400, detail="Invalid layout") from exc
                if not isinstance(layout, dict) or not isinstance(layout.get("layout"), dict) or not isinstance(layout.get("panels"), dict):
                    raise HTTPException(status_code=400, detail="Invalid layout")
                # Content-addressed, so sharing the same layout twice gives the same link.
                layout_id = sha256(meteorjson.dumps(layout, option=meteorjson.OPT_SORT_KEYS)).hexdigest()[:16]
                self._shared_layouts[layout_id] = layout
                self._shared_layouts.move_to_end(layout_id)
                while len(self._shared_layouts) > _MAX_SHARED_LAYOUTS:
                    self._shared_layouts.popitem(last=False)
                return {"id": layout_id}

            @api_router.get("{}/{}/{{layout_id}}".format(self._route, "shared-layouts"), include_in_schema=False)
            async def get_shared_perspective_layout(layout_id: str) -> dict:
                if layout_id not in self._shared_layouts:
                    raise HTTPException(status_code=404, detail="Unknown layout")
                self._shared_layouts.move_to_end(layout_id)
                return self._shared_layouts[layout_id]

        # add route to fetch layouts
        @api_router.get(
            "{}/{}".format(self._route, "meta"),
            responses=get_default_responses(),
            response_model=dict[
                str,
                (
                    None
                    | int  # limit
                    | str  # index, architecture
                    | list[str]  # index, unused tables
                    | dict[str, str | int | list[str] | dict[str, str]]
                ),
            ],
            tags=["Utility"],
        )
        async def get_perspective_meta():
            """
            This endpoint exposes perspective meta information, including limits,
            indexes, and architecture.
            """
            tables = self._get_tables()
            return {
                "limits": {**self.limits, **{k: v.limit for k, v in self.tables.items() if v.limit is not None}},
                "default_limit": self.default_limit,
                "indexes": {**self.indexes, **{k: v.index for k, v in self.tables.items() if v.index is not None}},
                "default_index": self.default_index,
                "architectures": {**self.architectures, **{k: v.architecture for k, v in self.tables.items() if v.architecture is not None}},
                "default_architecture": self.default_architecture,
                "layouts": self.layouts,
                "default_layout": self.default_layout,
                "default_layout_tables": self._select_default_layout_tables(tables),
                "tables": tables,
                "unused_tables": self._unused_tables,
                "table_sizes": self._get_table_sizes(),
            }

    def _select_default_layout_tables(self, available: Iterable[str]) -> list[str]:
        """The tables the generated default layout shows, in display order."""
        names = list(available)
        if self.default_layout_tables:
            known = set(names)
            return [name for name in self.default_layout_tables if name in known]
        return sorted(names)[: self.default_layout_max_tables]

    def _ui_table_options(self, table_name: str) -> dict[str, Any]:
        """The per-table options the Spaday Perspective panel needs.

        The panel mirrors a `client-server` table as a replica of the server table's view, which
        inherits the server's index and limit, so only the architecture is sent. An explicit index
        would apply to the replica instead, which is wrong for a server view.
        """
        return {"architecture": self._get_effective_config(table_name).architecture}

    def build_default_ui_layout(self, tables: dict[str, dict[str, str]]) -> dict[str, Any] | None:
        """Return a custom default Spaday workspace layout, or `None` to use the generated layout."""
        return None

    def ui(self, app: "GatewayUI") -> None:
        # Register the Perspective workspace as the main panel of the spaday UI. Data rides
        # Perspective's own websocket (mounted by rest() under the module's API version); the
        # spaday page only carries the workspace layout/theme config.
        from csp_gateway.server.web.spaday_ui import Region

        layouts = dict(self._layouts)
        tables = self._get_tables()
        app.add(
            Region.MAIN,
            app.perspective_panel(
                route=app.web_app.api_path(self._route, self.api_version),
                tables=list(tables.keys()),
                default_tables=self._select_default_layout_tables(tables),
                layouts=layouts,
                schemas=tables,
                default_layout=self.build_default_ui_layout(tables),
                table_options={name: self._ui_table_options(name) for name in tables},
                shared_layouts_route=app.web_app.api_path(f"{self._route}/shared-layouts", self.api_version) if self.share_layouts else None,
            ),
        )
        default_view = self.default_layout or "__default__"
        app.seed_store(view=default_view, layout_view=default_view)
        app.add(Region.HEADER_RIGHT, app.layout_selector(layouts, value=default_view), order=90)
        app.add(Region.HEADER_RIGHT, app.save_layout_button(), order=100)
        app.add(Region.HEADER_RIGHT, app.download_layout_button(), order=101)
        if self.share_layouts:
            app.add(Region.HEADER_RIGHT, app.share_layout_button(app.web_app.api_path(f"{self._route}/shared-layouts", self.api_version)), order=102)

    def run_perspective(self):
        """Launch the perspective threads"""
        psp_load_thread = get_thread(
            target=pull_data_thread,
            args=(self._queue, self._channel_groups, self._table_insts, self._partial_tables),
        )
        psp_load_thread.start()
