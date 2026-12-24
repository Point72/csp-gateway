`csp-gateway` is a framework for building high-performance streaming applications.

It is is composed of four major components:

- Engine: [csp](https://github.com/point72/csp), a streaming, complex event processor core
- API: [FastAPI](https://fastapi.tiangolo.com) REST/WebSocket API
- UI: [Perspective](https://perspective-dev.github.io/) and React based frontend with automatic table and chart visualizations
- Configuration: [ccflow](https://github.com/point72/ccflow), a [Pydantic](https://docs.pydantic.dev/latest/)/[Hydra](https://hydra.cc) based extensible, composeable dependency injection and configuration framework

## Table of Contents

- [Table of Contents](#table-of-contents)
- [First Example](#first-example)
- [Engine](#engine)
- [Modules](#modules)
- [Channels](#channels)
- [Gateway](#gateway)
- [What's Next](#whats-next)

## First Example

Before we look into the various parts of `csp-gateway`, lets look at a quick example.

```python
from csp_gateway import *
from csp_gateway.server.demo import ExampleGatewayChannels, ExampleModule

# instantiate gateway
gateway = Gateway(
    settings=GatewaySettings(),
    modules=[
        ExampleModule(),
        MountPerspectiveTables(),
        MountRestRoutes(force_mount_all=True),
    ],
    channels=ExampleGatewayChannels(),
)

# Run the gateway
# UI available at http://localhost:8000
# REST Docs available at http://localhost:8000/redoc
gateway.start(rest=True, ui=True)
```

This example does a few things:

- Creates the settings for the [`Gateway`](#Gateway) object
- Instantiates the [`Gateway`](#Gateway) with this settings, [`Channels`](#Channels), and [`Modules`](#Modules)
- Runs the [`Gateway`](#Gateway), which will launch the `csp` graph, start the webserver, and mount the UI

Let's look at each of these components one by one.

> [!TIP]
>
> This example is available in the source code: [`csp_gateway/server/demo/__main__.py`](https://github.com/Point72/csp-gateway/blob/main/csp_gateway/server/demo/__main__.py).
>
> You can run it locally via: `csp-gateway-start --config-dir=csp_gateway/server/demo +config=demo`
> or `python -m csp_gateway.server.demo`

## Engine

As the name suggests, `csp-gateway` is built on [csp](https://github.com/Point72/csp).
`csp` is a high performance, reactive, stream-processing framework implemented in C++ and Python.
`csp` provides two major primitives: `node` and `graph`.

- **`node`**: a single, stateful python function that _ticks_ when its inputs update
- **`graph`**: a python function that wires together different nodes

Additionally, the connection between nodes is represented as an **`edge`** - the ticking data stream between nodes.
In `csp` we call this a `ts` for short - a `ts[int]` is a ticking edge of Python `int`s.

`csp` has a lot of [documentation](https://github.com/Point72/csp/wiki) and [examples](https://github.com/Point72/csp/tree/main/examples) available to learn more.
For those familiar with `csp`, more details on the relationship between `csp` and `csp-gateway` can be found in [CSP Notes](CSP-Notes).

## Modules

A `Module` (`csp_gateway.GatewayModule`) is just a [Pydantic](https://docs.pydantic.dev/latest/) wrapper around a `csp` `node` or `graph`.
Here is an example like the demo code above:

```python
import csp

class ExampleData(GatewayStruct):
    x: int

class ExampleModule(GatewayModule):
    interval: timedelta = timedelta(seconds=1)

    @csp.node
    def subscribe(self, trigger: ts[bool]) -> ts[ExampleData]:
        with csp.state():
            last_x = 0
        if csp.ticked(trigger):
            last_x += 1
            return ExampleData(x=last_x)

    def connect(self, channels: ExampleGatewayChannels):
        # Create some CSP data streams
        data = self.subscribe(csp.timer(interval=self.interval, value=True))

        # Channels set via `set_channel`
        channels.set_channel(ExampleGatewayChannels.example, data)
```

It has a few important features:

- `GatewayModule`: All modules must be a subclass of `GatewayModule`, a [ccflow](https://github.com/Point72/ccflow) base model (an enhanced Pydantic `BaseModel`)
- `subscribe`: This is a normal `csp` `graph`. We could've named it anything
- `connect`: This is invoked when the gateway instance is launched
  - `connect` takes an instance of [`GatewayChannels`](#Channels), which is a named collection of `csp` `Edges` (or `ts` for short)
  - Data is subscribed from the channels by name, via `channels.get_channel(<name>)`
  - Data is published to the channels by name, via `channels.set_channel(<name>, <a ts of data matching what the channel expects>)`

Additionally, a `GatewayModule` can define methods and attributes:

- `rest(self, app: "GatewayWebApp")` which is invoked with an instance of the gateway's FastAPI webserver for mounting custom REST/Websocket endpoints
- `shutdown(self)` to deal with any clean shutdown routines
- `requires: ChannelSelection`, `disable: bool`, `block_set_channels_until: datetime`, `dynamic_keys(self)`, `dynamic_channels(self)`, `dynamic_state_channels(self)`: See [Advanced Usage notes](Develop#Advanced-Usage)

> [!TIP]
>
> A `GatewayModule` need not use `csp`! Some just interact with the webserver via `rest`.
> One example of this is the integrated logs viewer module `MountOutputsFolder`

`GatewayModule`s interact with data (and by extension, each other) via [`GatewayChannel`](#Channels), so let's look at that now.

## Channels

When a `Gateway` is built, it instantiates an instance of `GatewayChannels` (or a subclass), and passes it to each `GatewayModule` via the `connect` method.
`GatewayChannels` is a predefined collection of ticking `csp` edges - `ts` as described in [Engine](#Engine) above.

If `csp` is a ticking collection of nodes connected node-to-node, then a `csp-gateway` is more like a data bus.
`GatewayChannels` defines all of the available data on the bus, and `GatewayModules` connect and publish/subscribe to the channels they need.

Let's take a look at the `GatewayChannels` instance for the example above:

```python
class ExampleGatewayChannels(GatewayChannels):
    example: ts[ExampleData] = None
```

We can see our subclass `ExampleGatewayChannels` defines a single data stream, `example`, which is a ticking edge of `ExampleData` instances.
Any `GatewayModule` (and its underlying `csp` nodes or graphs) can access this data stream by name in its `connect` method.

> [!NOTE]
>
> A channel's records can be of any of these types, with nothing else to declare: `GatewayStruct`, a plain Pydantic `BaseModel` (a ccflow model included), a dataclass, a `csp.Struct`, or a `msgspec.Struct` where `msgspec` is installed.
> The REST API, websockets, Kafka, state, and Perspective tables take them all. A type that gives pydantic a schema of its own, with `__get_pydantic_core_schema__` and `__get_pydantic_json_schema__`, is served by the REST API and websockets as well.
> `GatewayStruct` records are given an `id` and a `timestamp`, can be looked up by `id`, and are recorded in JSON snapshots. For any other record type, the channel says so with a marker: see [Markers](#markers). Perspective tables also take [any type whose columns the channel declares](Modules#changing-a-channels-columns).
> `GatewayStruct` is a union of [`csp.Struct`](https://github.com/Point72/csp/wiki/csp.Struct-API) and Pydantic `BaseModel`. It provides the performance and `csp` integration benefits of `csp.Struct`, while having the type validation properties of a Pydantic `BaseModel`.

### Markers

A channel says more about itself in its `Annotated` metadata, around the time series. Each marker is read by the parts of the gateway it concerns, and a channel can have several:

```python
class MyChannels(GatewayChannels):
    orders: Annotated[ts[Order], State(keyby="order_id"), Identity(id="order_id", timestamp="created"), Snapshot(), Stage()] = None
```

| Marker                                      | What it does                                                                                                        |
| ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `State(keyby=...)`                          | Keeps the latest record for each key, for the state routes.                                                         |
| `Stage()`                                   | Lets records be staged before they are released into the channel.                                                   |
| `Identity(id=..., timestamp=...)`           | Says which fields of a record are its id and its timestamp, for a record type that is not a `GatewayStruct`.        |
| `Snapshot()`                                | Has the channel recorded in JSON snapshots and replayed from them, for a record type that is not a `GatewayStruct`. |
| `PerspectiveTransforms`, `EngineTransforms` | [Change what the channel's Perspective tables show](Modules#changing-a-channels-columns).                           |

A marker written inside the time series, as `ts[Annotated[Order, Stage()]]`, is refused when the channels class is defined.

**`Identity`** is what lets the records of a dataclass, plain Pydantic model, `csp.Struct` or `msgspec.Struct` channel be looked up and staged:

- The lookup routes are mounted for the channel. A record is registered as it ticks on the channel, so it can be looked up a moment after the send that carries it returns, and not while it is only staged.
- A `GatewayStruct`'s id is made for each record. A declared id is a key that records share, such as an order id: the latest record of the channel's type with an id is the one found by it, and a second send of the same id is not refused. A record is found by `/lookup/id/<id>` only where no record of another type has that id already, and a `GatewayStruct` sent with an id that such a record has is refused as one in use.
- Staging keys the channel's items by the declared id: an item staged with the id of one already in the area takes its place.
- A replay that gives records new ids and timestamps gives them to the fields the marker declares. A record type that cannot be changed once made, as a frozen dataclass cannot, is refused when such a replay is set up.

The record type has to have the fields the marker says it does, which is checked when the channels class is defined. On a `GatewayStruct` channel the marker only changes which field staging keys by.

**`Snapshot`** has a channel recorded by `ReplayEngineJSON`, `ReplayEngineKafka` and the other modules that record engine cycles. Channels of `GatewayStruct` records are recorded with no marker, and channels of other record types only where they are marked, so adding a marker is the only thing that changes what a gateway records.

- The record type is checked when the channels class is defined: it has to be written as JSON and read back as it was written. A Pydantic model whose field is read by an alias and written by its name, or left out of what is written, is refused, with what to change, as is a type that holds one.
- A record can still hold a value JSON has no form for, such as an arbitrary object in an `object` field, which is only known when it ticks. That engine cycle is written without that channel and with the others, and the channel is reported in the log once.
- A record is replayed by validating what was written, as any JSON is read: a record made without validation that holds a value its own type refuses fails the replay, a `__post_init__` runs again, and a dataclass field that is not set when it is made comes back as its default.
- A file written with a marked channel has that channel in every line, so a gateway whose channels class does not have it cannot read the file. This is the same as for any channel added to or removed from a channels class.
- Without an `Identity`, a replayed record keeps the id and timestamp it was recorded with, whatever the replay is told to renew.

Recall from above:

```python
    # Channels set via `set_channel`
    channels.set_channel(ExampleGatewayChannels.example, data)
```

`GatewayChannels` instances provide two methods for getting/setting data:

- `get_channel(self, field: str, indexer: Union[int, str] = None) -> Union[Edge, Dict[Any, Edge], List[Edge]]`: Get a channel by name and return the ticking edge for use in `csp` nodes and graphs
- `set_channel(self, field: str, edge: Union[Edge, Dict[Any, Edge], List[Edge]], indexer: Union[int, str] = None) -> None`: Set a channel by name to a given ticking edge, will be demultiplexed with other setters

> [!TIP]
>
> `indexer` in the above methods is for use with [csp dictionary baskets](https://github.com/Point72/csp/wiki/CSP-Node#basket-outputs)

`GatewayChannels` also have the ability to create and maintain state, which is particularly useful in the REST API. State is managed by an in-memory [DuckDB](https://duckdb.org/) instance.

State can be declared two ways:

1. **Annotation** (on the channel definition):

   ```python
   from typing import Annotated
   from csp_gateway import State, GatewayChannels

   class MyChannels(GatewayChannels):
       example_with_state: Annotated[ts[ExampleData], State(("id", "x"))] = None
       # multiple State() annotations are allowed; each may set an `alias`
       example_multi: Annotated[
           ts[ExampleData],
           State(("id", "x")),
           State(("id", "y"), alias="example_multi_alt"),
       ] = None
   ```

1. **Imperative**, from a module's `connect` method via `set_state`:

   - `set_state(self, edge: Edge, field: str, keyby: Union[str, Tuple[str, ...]], indexer: Union[str, int] = None) -> None`: Collect state of `edge` by a certain attribute, exposed under `field`

- `get_state(self, field: str, indexer: Union[str, int] = None) -> Any`: Get the current state collected for a state `field` as a ticking object

`GatewayChannels` can tell the REST API to allow a certain channel to be sent in via POST requests:

- `add_send_channel(self, field: str, indexer: Union[str, int] = None) -> None`

Finally, `GatewayChannels` can be interacted with from outside `csp`.
This is the primary API for both the [REST API](API) and the [integrated Python client](Client):

- `last(self, field: str, indexer: Union[str, int] = None, *, timeout=None) -> None`: Get the last ticked value on a channel
- `next(self, field: str, indexer: Union[str, int] = None, *, timeout=None) -> None`: Get (wait for) the next ticked value on a channel
- `state(self, field: str, indexer: Union[str, int] = None, *, timeout=None) -> Any`: Get the state collected for a state `field`
- `query(self, field: str, indexer: Union[str, int] = None, query: "Query" = None) -> Any`: Query the state on a channel (see [API](API) for more about `Query`)
- `send(self, field: str, value: Any, indexer: Union[str, int] = None) -> None`: Send new data to a channel, from outside the `csp` graph

## Gateway

The final part of our example is the `Gateway` instance itself. It takes as arguments:

- `GatewaySettings`: a `pydantic.BaseSettings` instance containing static information about the `Gateway` including name, port, etc
- list of `GatewayModule` instances
- a `GatewayChannels` instance

It then runs through the following steps:

- Loop through the `GatewayModule` instances and call `connect` with the `GatewayChannels` instance
- Ensure that all channels requested by `GatewayModule` instances are provided by other `GatewayModule` instances (See [CSP Notes](CSP-Notes) for more details)
- Instantiate the FastAPI instance, if enabled
- Loop through the `GatewayModule` instances and call `rest`, if enabled
- Start the `csp` graph
- Start the FastAPI webserver

The `Gateway` instance has two main methods:

- `start(self, user_graph: Optional[Any] = None, realtime: bool = True, block: bool = True, show: bool = False, rest: bool = False, ui: bool = False, **kwargs)`: Start the gateway
- `stop(self, **kwargs)`: stop the gateway

At this point, we have a modular streaming graph-based application complete with a REST API and a web UI.

## What's Next

- [API](API) for more information on the integrated OpenAPI-compatible REST API, and the streaming Websocket API
- [Client](Client) for more information on the provided Python client
- [UI](UI) for more information on the [Perspective](https://perspective-dev.github.io/)-based React frontend
- [Configuration](Configuration) for more information about driving your application completely from yaml-based configuration
- Check out the much more complicated [Omnibus Example](https://github.com/Point72/csp-gateway/blob/main/csp_gateway/server/demo/omnibus.py)
