//! Encoded rows of a state, assembled into a `/state` response with the GIL released.
//!
//! `csp_gateway/server/gateway/csp/state.py` keeps a `RowStore` per state once the state is first
//! queried over REST; `csp_gateway/server/web/routes/state.py` fills and assembles its snapshots.
//! Ids are passed as int64 buffers (numpy arrays), and rows as the JSON arrays the Python encoder
//! writes. Every lock of the store is taken with the GIL released, and held only for map operations.

use std::mem::MaybeUninit;
use std::sync::Arc;

use csp_gateway::rows::{rows_of_array, Error, RowStore, Snapshot};
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyIndexError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};

pub(crate) fn py_err(error: Error) -> PyErr {
    match error {
        Error::OutOfRange(_) => PyIndexError::new_err(error.to_string()),
        _ => PyValueError::new_err(error.to_string()),
    }
}

/// The ids of a one-dimensional int64 buffer in native byte order, in order.
pub(crate) fn ids_of(py: Python<'_>, ids: PyBuffer<i64>) -> PyResult<Vec<i64>> {
    let foreign = if cfg!(target_endian = "little") {
        [b'>', b'!']
    } else {
        [b'<', b'<']
    };
    let swapped = ids
        .format()
        .to_bytes()
        .first()
        .is_some_and(|order| foreign.contains(order));
    if ids.dimensions() != 1 || swapped {
        return Err(PyValueError::new_err(
            "ids must be a one-dimensional int64 buffer in native byte order",
        ));
    }
    ids.to_vec(py)
}

/// Encoded rows by int64 id.
#[pyclass(module = "csp_gateway.csp_gateway.rows", name = "RowStore")]
pub(crate) struct PyRowStore {
    pub(crate) store: Arc<RowStore>,
}

/// Stores and snapshots of this many rows are dropped with the GIL released: dropping a row touches
/// its allocation.
const DETACHED_DROP: usize = 10_000;

/// Drops `store` with the GIL released where this is its last reference and it holds many rows.
fn release(store: &mut Arc<RowStore>) -> Option<Arc<RowStore>> {
    (Arc::strong_count(store) == 1 && store.stats().ids >= DETACHED_DROP)
        .then(|| std::mem::take(store))
}

impl Drop for PyRowStore {
    fn drop(&mut self) {
        if let Some(store) = release(&mut self.store) {
            Python::attach(|py| py.detach(move || drop(store)));
        }
    }
}

#[pymethods]
impl PyRowStore {
    #[new]
    fn new() -> Self {
        PyRowStore {
            store: Arc::default(),
        }
    }

    /// Drops the rows of `ids`, whose records were replaced; fills of them in flight are not kept.
    fn invalidate(&self, py: Python<'_>, ids: PyBuffer<i64>) -> PyResult<()> {
        let ids = ids_of(py, ids)?;
        py.detach(|| self.store.invalidate(&ids));
        Ok(())
    }

    /// The rows of `ids` as they are now, in order, as a `Snapshot` to fill and assemble.
    fn snapshot(&self, py: Python<'_>, ids: PyBuffer<i64>) -> PyResult<PySnapshot> {
        let ids = ids_of(py, ids)?;
        let snapshot = py.detach(|| self.store.snapshot(ids));
        Ok(PySnapshot {
            store: self.store.clone(),
            snapshot,
        })
    }

    /// `{"rows": ids with a row, "bytes": bytes of those rows, "ids": ids tracked}`.
    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let stats = py.detach(|| self.store.stats());
        let dict = PyDict::new(py);
        dict.set_item("rows", stats.rows)?;
        dict.set_item("bytes", stats.bytes)?;
        dict.set_item("ids", stats.ids)?;
        Ok(dict)
    }
}

/// The rows of one query, in its order, unaffected by later changes to the store.
#[pyclass(module = "csp_gateway.csp_gateway.rows", name = "Snapshot")]
pub(crate) struct PySnapshot {
    pub(crate) store: Arc<RowStore>,
    pub(crate) snapshot: Snapshot,
}

impl Drop for PySnapshot {
    fn drop(&mut self) {
        let store = release(&mut self.store);
        if store.is_some() || self.snapshot.len() >= DETACHED_DROP {
            let snapshot = std::mem::take(&mut self.snapshot);
            Python::attach(|py| py.detach(move || drop((snapshot, store))));
        }
    }
}

#[pymethods]
impl PySnapshot {
    fn __len__(&self) -> usize {
        self.snapshot.len()
    }

    /// Positions of the rows still to fill, ascending.
    fn missing(&self, py: Python<'_>) -> Vec<usize> {
        py.detach(|| self.snapshot.missing())
    }

    /// Fills the rows at `positions` with the elements of the JSON array `rows`, encoded from the
    /// records the snapshot was taken against.
    fn fill(
        &mut self,
        py: Python<'_>,
        positions: Vec<usize>,
        rows: &Bound<'_, PyBytes>,
    ) -> PyResult<()> {
        let array = rows.as_bytes();
        let (store, snapshot) = (&self.store, &mut self.snapshot);
        py.detach(|| store.fill(snapshot, &positions, rows_of_array(array, positions.len())?))
            .map_err(py_err)
    }

    /// `prefix`, the rows `start:stop` joined by commas, then `suffix`, written straight into the
    /// returned bytes.
    #[pyo3(signature = (start=0, stop=None, prefix=b"".as_slice(), suffix=b"".as_slice()))]
    fn assemble<'py>(
        &self,
        py: Python<'py>,
        start: usize,
        stop: Option<usize>,
        prefix: &[u8],
        suffix: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let stop = stop.unwrap_or(usize::MAX);
        let snapshot = &self.snapshot;
        let len = py
            .detach(|| snapshot.assembled_len(start, stop, prefix, suffix))
            .map_err(py_err)?;
        let size =
            ffi::Py_ssize_t::try_from(len).map_err(|_| PyValueError::new_err("rows too large"))?;
        // SAFETY: the GIL is held. A null source leaves the `len` bytes uninitialised, rather than
        // zeroed with the GIL held as `PyBytes::new_with` would.
        let bytes = unsafe {
            Bound::from_owned_ptr_or_err(
                py,
                ffi::PyBytes_FromStringAndSize(std::ptr::null(), size),
            )?
        };
        // SAFETY: the object is a new bytes object of `len` bytes, which nothing else can see until it
        // is returned, so it is written without the GIL; on error it is dropped unread.
        let out = unsafe {
            std::slice::from_raw_parts_mut(
                ffi::PyBytes_AsString(bytes.as_ptr()).cast::<MaybeUninit<u8>>(),
                len,
            )
        };
        py.detach(|| snapshot.write(start, stop, prefix, suffix, out))
            .map_err(py_err)?;
        // SAFETY: it is a bytes object.
        Ok(unsafe { bytes.cast_into_unchecked() })
    }
}

pub fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    let module = PyModule::new(py, "rows")?;
    module.add_class::<PyRowStore>()?;
    module.add_class::<PySnapshot>()?;
    Ok(module)
}
