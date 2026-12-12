use pyo3::prelude::*;

mod encode;
mod psp;
mod rows;
mod store;

// The bindings read Python objects assuming the GIL serializes access; a free-threaded build must keep it on.
#[pymodule(gil_used = true)]
fn csp_gateway(py: Python, m: &Bound<PyModule>) -> PyResult<()> {
    m.add_submodule(&encode::module(py)?)?;
    m.add_submodule(&psp::module(py)?)?;
    m.add_submodule(&rows::module(py)?)?;
    m.add_submodule(&store::module(py)?)?;
    Ok(())
}
