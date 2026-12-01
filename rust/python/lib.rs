use pyo3::prelude::*;

mod psp;

#[pymodule]
fn csp_gateway(py: Python, m: &Bound<PyModule>) -> PyResult<()> {
    m.add_submodule(&psp::module(py)?)?;
    Ok(())
}
