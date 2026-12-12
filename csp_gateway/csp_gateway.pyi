from types import ModuleType

#: Reads the plain columns of a batch of structs into Arrow buffers: see `csp_gateway.utils.struct.psp`.
psp: ModuleType

#: Writes lists of structs as JSON without calling into Python: see `csp_gateway.utils.struct.base`.
encode: ModuleType

#: Encoded rows of a state, assembled into JSON arrays with the GIL released: see `csp_gateway.server.gateway.csp.state`.
rows: ModuleType

#: The keyed latest-record index of NativeState, with filters over typed columns: see `csp_gateway.server.gateway.csp.state`.
store: ModuleType
