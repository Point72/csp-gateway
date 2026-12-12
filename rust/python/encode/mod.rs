//! Writes a list of pydantic models as JSON, following a plan of their fields, without calling into Python.
//!
//! `csp_gateway/utils/struct/base.py` builds the plan from a `GatewayStruct`'s core schema, and only
//! where every field is of a kind written here exactly as pydantic writes it. `dump` returns None for
//! any value that is not exactly its planned Python type, which leaves the records to pydantic.

use std::ptr;

use csp_gateway::encode::{self, Date, DateTime, InfNan, Time};
use csp_gateway::rows::Row;
use pyo3::exceptions::PyValueError;
use pyo3::gc::PyVisit;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyString, PyTuple, PyType};
use pyo3::{ffi, intern, PyTraverseError};

use crate::rows::{py_err, PySnapshot};

/// Nesting deeper than this in an `Any` value is left to pydantic.
const MAX_DEPTH: usize = 64;

enum Node {
    Str,
    Int,
    Bool,
    Float(InfNan),
    Datetime,
    Date,
    Time,
    Timedelta,
    /// `GatewayStruct._serialize_timestamp`: a datetime written as naive UTC.
    Timestamp,
    Nullable(Box<Node>),
    List(Box<Node>),
    /// A dict with `str` keys.
    Dict(Box<Node>),
    /// What pydantic infers for an `Any` value, for JSON's own types only.
    Any(InfNan),
    /// Enum members, each with the JSON pydantic writes for it.
    Enum(Vec<(Py<PyAny>, Vec<u8>)>),
    Model(Model),
}

struct Field {
    name: Py<PyString>,
    /// The object key, colon included, or None for a field pydantic excludes.
    key: Option<Vec<u8>>,
    /// Whether the field is omitted unless the record's `__pydantic_fields_set__` has it.
    check_unset: bool,
    node: Option<Node>,
}

struct Model {
    cls: Py<PyType>,
    fields: Vec<Field>,
    check_unset: bool,
    /// The `check_unset` fields by name hash, for `Writer::unset_mask`: `(hash, field index, bit)` at slot
    /// `hash & (len - 1)` or the next free one. Empty where there are more than 64 of them.
    unset_names: Vec<Option<(ffi::Py_hash_t, usize, u32)>>,
}

fn read_str<'a>(value: &'a Bound<'_, PyAny>) -> PyResult<&'a str> {
    value.cast::<PyString>()?.to_str()
}

fn read_inf_nan(mode: &Bound<'_, PyAny>) -> PyResult<InfNan> {
    match read_str(mode)? {
        "null" => Ok(InfNan::Null),
        "constants" => Ok(InfNan::Constants),
        "strings" => Ok(InfNan::Strings),
        _ => Err(PyValueError::new_err("invalid inf/nan mode")),
    }
}

/// A node is a tuple: its kind, named after the core schema type it writes, then its arguments.
fn read_node(spec: &Bound<'_, PyAny>) -> PyResult<Node> {
    let spec = spec.cast::<PyTuple>()?;
    let kind = spec.get_item(0)?;
    let argument = || spec.get_item(1);
    let inner = || -> PyResult<Box<Node>> { Ok(Box::new(read_node(&argument()?)?)) };
    Ok(match read_str(&kind)? {
        "str" => Node::Str,
        "int" => Node::Int,
        "bool" => Node::Bool,
        "float" => Node::Float(read_inf_nan(&argument()?)?),
        "datetime" => Node::Datetime,
        "date" => Node::Date,
        "time" => Node::Time,
        "timedelta" => Node::Timedelta,
        "timestamp" => Node::Timestamp,
        "nullable" => Node::Nullable(inner()?),
        "list" => Node::List(inner()?),
        "dict" => Node::Dict(inner()?),
        "any" => Node::Any(read_inf_nan(&argument()?)?),
        "enum" => {
            let (_, members, fragments): (String, Vec<Py<PyAny>>, Vec<Vec<u8>>) = spec.extract()?;
            Node::Enum(members.into_iter().zip(fragments).collect())
        }
        "model" => Node::Model(read_model(spec)?),
        _ => return Err(PyValueError::new_err("invalid plan node")),
    })
}

/// `("model", cls, ((name, key, check_unset, node), ...))`, where an excluded field has no key and no node.
fn read_model(spec: &Bound<'_, PyTuple>) -> PyResult<Model> {
    let cls = spec.get_item(1)?.cast_into::<PyType>()?.unbind();
    let mut fields = Vec::new();
    for field in spec.get_item(2)?.cast::<PyTuple>()?.iter() {
        let (name, key, check_unset, node): (
            Py<PyString>,
            Option<String>,
            bool,
            Option<Bound<'_, PyAny>>,
        ) = field.extract()?;
        fields.push(Field {
            name,
            key: key.as_deref().map(encode::key),
            check_unset,
            node: node.map(|node| read_node(&node)).transpose()?,
        });
    }
    let unset: Vec<usize> = (0..fields.len())
        .filter(|&index| fields[index].check_unset)
        .collect();
    let mut unset_names = Vec::new();
    if unset.len() <= 64 {
        unset_names.resize((unset.len() * 2).next_power_of_two(), None);
        let mask = unset_names.len() - 1;
        for (bit, &index) in unset.iter().enumerate() {
            let hash = fields[index].name.bind(spec.py()).hash()?;
            let mut slot = hash as usize & mask;
            while unset_names[slot].is_some() {
                slot = (slot + 1) & mask;
            }
            unset_names[slot] = Some((hash, index, bit as u32));
        }
    }
    Ok(Model {
        cls,
        check_unset: !unset.is_empty(),
        fields,
        unset_names,
    })
}

fn visit_node(node: &Node, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
    match node {
        Node::Nullable(inner) | Node::List(inner) | Node::Dict(inner) => visit_node(inner, visit),
        Node::Enum(members) => members
            .iter()
            .try_for_each(|(member, _)| visit.call(member)),
        Node::Model(model) => visit_model(model, visit),
        _ => Ok(()),
    }
}

fn visit_model(model: &Model, visit: &PyVisit<'_>) -> Result<(), PyTraverseError> {
    visit.call(&model.cls)?;
    for field in &model.fields {
        visit.call(&field.name)?;
        if let Some(node) = &field.node {
            visit_node(node, visit)?;
        }
    }
    Ok(())
}

/// How to write records of one class, built by `compile`.
#[pyclass(frozen, module = "csp_gateway.csp_gateway.encode")]
struct Plan {
    root: Model,
}

#[pymethods]
impl Plan {
    fn __traverse__(&self, visit: PyVisit<'_>) -> Result<(), PyTraverseError> {
        visit_model(&self.root, &visit)
    }
}

/// The plan `base.py` describes as nested tuples, a model node; see `read_model`.
#[pyfunction]
fn compile(plan: &Bound<'_, PyTuple>) -> PyResult<Plan> {
    Ok(Plan {
        root: read_model(plan)?,
    })
}

/// The state of one `dump` call.
struct Writer<'py> {
    py: Python<'py>,
    out: Vec<u8>,
    utc: *mut ffi::PyObject,
    timezone: *mut ffi::PyTypeObject,
}

/// The date of a `datetime.date`, or of a `datetime.datetime`.
///
/// # Safety
/// `object` is a live exact date or datetime, and the GIL is held.
unsafe fn date(object: *mut ffi::PyObject) -> Date {
    Date {
        year: ffi::PyDateTime_GET_YEAR(object) as u16,
        month: ffi::PyDateTime_GET_MONTH(object) as u8,
        day: ffi::PyDateTime_GET_DAY(object) as u8,
    }
}

/// Takes a pending Python error, which every caller turns into "not handled".
fn clear(py: Python<'_>) -> PyResult<bool> {
    drop(PyErr::take(py));
    Ok(false)
}

impl<'py> Writer<'py> {
    fn new(py: Python<'py>) -> Self {
        // SAFETY: the GIL is held and the datetime C API was loaded with the module.
        let utc = unsafe { ffi::PyDateTime_TimeZone_UTC() };
        Writer {
            py,
            out: Vec::new(),
            utc,
            // SAFETY: `utc` is a live `datetime.timezone`.
            timezone: unsafe { ffi::Py_TYPE(utc) },
        }
    }

    /// A datetime's UTC offset in microseconds: `Some(None)` where it is naive, None where its tzinfo is
    /// not a fixed `datetime.timezone`, whose offset needs no Python to read.
    fn offset(&self, value: &Bound<'py, PyAny>) -> PyResult<Option<Option<i64>>> {
        // SAFETY: `value` is an exact datetime and the GIL is held; `tzinfo` is borrowed from it.
        let tzinfo = unsafe { ffi::PyDateTime_DATE_GET_TZINFO(value.as_ptr()) };
        if tzinfo == unsafe { ffi::Py_None() } {
            return Ok(Some(None));
        }
        if tzinfo == self.utc {
            return Ok(Some(Some(0)));
        }
        // SAFETY: as above.
        if unsafe { ffi::Py_TYPE(tzinfo) } != self.timezone {
            return Ok(None);
        }
        // SAFETY: as above; held while `utcoffset` runs, a C method of `datetime.timezone`.
        let tzinfo = unsafe { Bound::from_borrowed_ptr(self.py, tzinfo) };
        let delta = tzinfo.call_method1(intern!(self.py, "utcoffset"), (value,))?;
        let delta = delta.as_ptr();
        // SAFETY: a `datetime.timezone` holds a timedelta, which may be of a subclass.
        let micros = unsafe {
            (i64::from(ffi::PyDateTime_DELTA_GET_DAYS(delta)) * 86_400
                + i64::from(ffi::PyDateTime_DELTA_GET_SECONDS(delta)))
                * 1_000_000
                + i64::from(ffi::PyDateTime_DELTA_GET_MICROSECONDS(delta))
        };
        Ok(Some(Some(micros)))
    }

    /// Which of `model`'s `check_unset` fields the record's `__pydantic_fields_set__` has, one bit each in field
    /// order, from one pass over the set rather than a lookup per field. None where the model has no
    /// `unset_names`, or the set has an entry other than a str, as hashing or comparing it could run Python.
    fn unset_mask(&self, model: &Model, set: &Bound<'py, PyAny>) -> Option<u64> {
        let names = &model.unset_names;
        if names.is_empty() {
            return None;
        }
        let mut present = 0;
        for entry in set.try_iter().ok()? {
            let entry = entry.ok()?;
            let entry = entry.as_ptr();
            // SAFETY: the GIL is held and `entry` is a live object; a str's hash and comparison run no Python.
            unsafe {
                if ffi::PyUnicode_CheckExact(entry) == 0 {
                    return None;
                }
                let entry_hash = ffi::PyObject_Hash(entry);
                let mut slot = entry_hash as usize & (names.len() - 1);
                while let Some((hash, index, bit)) = names[slot] {
                    let name = model.fields[index].name.as_ptr();
                    if hash == entry_hash
                        && (entry == name || ffi::PyUnicode_Compare(entry, name) == 0)
                    {
                        present |= 1 << bit;
                        break;
                    }
                    slot = (slot + 1) & (names.len() - 1);
                }
            }
        }
        Some(present)
    }

    /// Writes `value` per `node`. `Ok(false)` where pydantic has to write it; the output is then unusable.
    fn node(&mut self, node: &Node, value: &Bound<'py, PyAny>, depth: usize) -> PyResult<bool> {
        let py = self.py;
        // pydantic writes a None where any other type is expected as null, without a warning; only an enum's
        // own serializer may see it.
        if value.is_none() && !matches!(node, Node::Enum(_)) {
            self.out.extend_from_slice(b"null");
            return Ok(true);
        }
        let object = value.as_ptr();
        // SAFETY (for every block below): the GIL is held, `value` is a live object, and each accessor is
        // only used on an object of the type checked just before. Python keeps every field of a date, time
        // and datetime in range, so speedate formats them without panicking.
        Ok(match node {
            Node::Str => {
                if unsafe { ffi::PyUnicode_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                let mut len: ffi::Py_ssize_t = 0;
                let text = unsafe { ffi::PyUnicode_AsUTF8AndSize(object, &mut len) };
                if text.is_null() {
                    // A lone surrogate, which pydantic reports as an error.
                    return clear(py);
                }
                let bytes = unsafe { std::slice::from_raw_parts(text.cast::<u8>(), len as usize) };
                let Ok(text) = std::str::from_utf8(bytes) else {
                    return Ok(false);
                };
                encode::write_str(&mut self.out, text);
                true
            }
            Node::Int => {
                if unsafe { ffi::PyLong_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                let mut overflow = 0;
                let number = unsafe { ffi::PyLong_AsLongLongAndOverflow(object, &mut overflow) };
                if overflow != 0 {
                    return Ok(false);
                }
                encode::write_i64(&mut self.out, number);
                true
            }
            Node::Bool => {
                if object == unsafe { ffi::Py_True() } {
                    self.out.extend_from_slice(b"true");
                } else if object == unsafe { ffi::Py_False() } {
                    self.out.extend_from_slice(b"false");
                } else {
                    return Ok(false);
                }
                true
            }
            Node::Float(mode) => {
                if unsafe { ffi::PyFloat_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                encode::write_f64(
                    &mut self.out,
                    unsafe { ffi::PyFloat_AS_DOUBLE(object) },
                    *mode,
                );
                true
            }
            Node::Datetime | Node::Timestamp => {
                if unsafe { ffi::PyDateTime_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                let mut datetime = unsafe {
                    DateTime {
                        date: date(object),
                        time: Time {
                            hour: ffi::PyDateTime_DATE_GET_HOUR(object) as u8,
                            minute: ffi::PyDateTime_DATE_GET_MINUTE(object) as u8,
                            second: ffi::PyDateTime_DATE_GET_SECOND(object) as u8,
                            microsecond: ffi::PyDateTime_DATE_GET_MICROSECOND(object) as u32,
                            tz_offset: None,
                        },
                    }
                };
                let Some(offset) = self.offset(value)? else {
                    return Ok(false);
                };
                match (node, offset) {
                    (_, None) => {}
                    // `_serialize_timestamp` writes `astimezone(UTC)` without its offset.
                    (Node::Timestamp, Some(offset)) => match encode::to_utc(&datetime, offset) {
                        Some(utc) => datetime = utc,
                        None => return Ok(false),
                    },
                    // pydantic rounds an offset to whole seconds; only whole ones are taken here. Python keeps
                    // an offset within a day.
                    (_, Some(offset)) if offset % 1_000_000 == 0 => {
                        datetime.time.tz_offset = Some((offset / 1_000_000) as i32);
                    }
                    _ => return Ok(false),
                }
                encode::write_temporal(&mut self.out, datetime);
                true
            }
            Node::Date => {
                if unsafe { ffi::PyDate_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                encode::write_temporal(&mut self.out, unsafe { date(object) });
                true
            }
            Node::Time => {
                if unsafe { ffi::PyTime_CheckExact(object) } == 0
                    || unsafe { ffi::PyDateTime_TIME_GET_TZINFO(object) }
                        != unsafe { ffi::Py_None() }
                {
                    return Ok(false);
                }
                let time = unsafe {
                    Time {
                        hour: ffi::PyDateTime_TIME_GET_HOUR(object) as u8,
                        minute: ffi::PyDateTime_TIME_GET_MINUTE(object) as u8,
                        second: ffi::PyDateTime_TIME_GET_SECOND(object) as u8,
                        microsecond: ffi::PyDateTime_TIME_GET_MICROSECOND(object) as u32,
                        tz_offset: None,
                    }
                };
                encode::write_temporal(&mut self.out, time);
                true
            }
            Node::Timedelta => {
                if unsafe { ffi::PyDelta_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                let seconds = unsafe {
                    encode::timedelta_seconds(
                        i64::from(ffi::PyDateTime_DELTA_GET_DAYS(object)),
                        i64::from(ffi::PyDateTime_DELTA_GET_SECONDS(object)),
                        i64::from(ffi::PyDateTime_DELTA_GET_MICROSECONDS(object)),
                    )
                };
                // Always finite: a timedelta spans less than 2^47 seconds.
                encode::write_f64(&mut self.out, seconds, InfNan::Null);
                true
            }
            Node::Nullable(inner) => self.node(inner, value, depth)?,
            Node::List(inner) => {
                if unsafe { ffi::PyList_CheckExact(object) } == 0 {
                    return Ok(false);
                }
                self.list(inner, value.cast::<PyList>()?, depth)?
            }
            Node::Dict(inner) => self.dict(inner, value, depth)?,
            Node::Any(mode) => self.any(*mode, value, depth)?,
            Node::Enum(members) => {
                match members.iter().find(|(member, _)| member.as_ptr() == object) {
                    Some((_, fragment)) => {
                        self.out.extend_from_slice(fragment);
                        true
                    }
                    None => false,
                }
            }
            Node::Model(model) => self.model(model, value, depth)?,
        })
    }

    fn list(&mut self, inner: &Node, list: &Bound<'py, PyList>, depth: usize) -> PyResult<bool> {
        self.out.push(b'[');
        let mut index = 0;
        // Re-read the length each step, and own each item: a fields-set lookup can run Python that changes them.
        while index < list.len() {
            if index > 0 {
                self.out.push(b',');
            }
            if !self.node(inner, &list.get_item(index)?, depth + 1)? {
                return Ok(false);
            }
            index += 1;
        }
        self.out.push(b']');
        Ok(true)
    }

    /// A dict with exactly-`str` keys, each value written per `inner`.
    fn dict(&mut self, inner: &Node, dict: &Bound<'py, PyAny>, depth: usize) -> PyResult<bool> {
        let py = self.py;
        let object = dict.as_ptr();
        // SAFETY: the GIL is held and `dict` is a live exact dict; each key and value is owned while in use.
        unsafe {
            if ffi::PyDict_CheckExact(object) == 0 {
                return Ok(false);
            }
            self.out.push(b'{');
            let mut position: ffi::Py_ssize_t = 0;
            let mut key = ptr::null_mut();
            let mut value = ptr::null_mut();
            let mut first = true;
            while ffi::PyDict_Next(object, &mut position, &mut key, &mut value) != 0 {
                let key = Bound::from_borrowed_ptr(py, key);
                let value = Bound::from_borrowed_ptr(py, value);
                if !first {
                    self.out.push(b',');
                }
                first = false;
                // A None key would otherwise be written as a bare `null`; pydantic writes "None".
                if ffi::PyUnicode_CheckExact(key.as_ptr()) == 0
                    || !self.node(&Node::Str, &key, depth + 1)?
                {
                    return Ok(false);
                }
                self.out.push(b':');
                if !self.node(inner, &value, depth + 1)? {
                    return Ok(false);
                }
            }
        }
        self.out.push(b'}');
        Ok(true)
    }

    /// An `Any` value, as pydantic infers it, for None, bool, int, float, str and exactly-typed lists,
    /// tuples and str-keyed dicts of those.
    fn any(&mut self, mode: InfNan, value: &Bound<'py, PyAny>, depth: usize) -> PyResult<bool> {
        if depth > MAX_DEPTH {
            return Ok(false);
        }
        let object = value.as_ptr();
        // SAFETY: the GIL is held and `value` is a live object.
        unsafe {
            if value.is_none() {
                self.out.extend_from_slice(b"null");
                Ok(true)
            } else if object == ffi::Py_True() || object == ffi::Py_False() {
                self.node(&Node::Bool, value, depth)
            } else if ffi::PyLong_CheckExact(object) != 0 {
                self.node(&Node::Int, value, depth)
            } else if ffi::PyFloat_CheckExact(object) != 0 {
                self.node(&Node::Float(mode), value, depth)
            } else if ffi::PyUnicode_CheckExact(object) != 0 {
                self.node(&Node::Str, value, depth)
            } else if ffi::PyList_CheckExact(object) != 0 {
                self.list(&Node::Any(mode), value.cast::<PyList>()?, depth)
            } else if ffi::PyTuple_CheckExact(object) != 0 {
                self.list(&Node::Any(mode), &value.cast::<PyTuple>()?.to_list(), depth)
            } else if ffi::PyDict_CheckExact(object) != 0 {
                self.dict(&Node::Any(mode), value, depth)
            } else {
                Ok(false)
            }
        }
    }

    /// A model: its `__dict__` in field order, without the fields it leaves implicitly unset.
    fn model(&mut self, model: &Model, value: &Bound<'py, PyAny>, depth: usize) -> PyResult<bool> {
        let py = self.py;
        // SAFETY: `value` is a live object.
        if unsafe { ffi::Py_TYPE(value.as_ptr()) } != model.cls.as_ptr().cast() {
            return Ok(false);
        }
        // SAFETY: `value` is a live object and the GIL is held; the result is a new reference or null.
        let Some(dict) = (unsafe {
            Bound::from_owned_ptr_or_opt(
                py,
                ffi::PyObject_GenericGetDict(value.as_ptr(), ptr::null_mut()),
            )
        }) else {
            return clear(py);
        };
        // SAFETY: `dict` is a live object.
        if unsafe { ffi::PyDict_CheckExact(dict.as_ptr()) } == 0 {
            return Ok(false);
        }
        let mut fields_set = None;
        let mut unset_mask = None;
        if model.check_unset {
            // Generic lookup reads the slot without any `__getattr__` a model may define.
            // SAFETY: as above.
            let Some(set) = (unsafe {
                Bound::from_owned_ptr_or_opt(
                    py,
                    ffi::PyObject_GenericGetAttr(
                        value.as_ptr(),
                        intern!(py, "__pydantic_fields_set__").as_ptr(),
                    ),
                )
            }) else {
                return clear(py);
            };
            // SAFETY: `set` is a live object.
            if unsafe { ffi::PySet_CheckExact(set.as_ptr()) } == 0 {
                return Ok(false);
            }
            unset_mask = self.unset_mask(model, &set);
            fields_set = Some(set);
        }
        self.out.push(b'{');
        let mut first = true;
        let mut bit = 0;
        let mut position: ffi::Py_ssize_t = 0;
        for field in &model.fields {
            let mut key = ptr::null_mut();
            let mut item = ptr::null_mut();
            // SAFETY: `dict` is a live exact dict and the GIL is held; key and value are owned while in use.
            let (key, item) = unsafe {
                if ffi::PyDict_Next(dict.as_ptr(), &mut position, &mut key, &mut item) == 0 {
                    return Ok(false);
                }
                (
                    Bound::from_borrowed_ptr(py, key),
                    Bound::from_borrowed_ptr(py, item),
                )
            };
            // pydantic writes a model's `__dict__` in its own order and skips keys that are not fields; only the
            // declared order, then any such keys, is planned.
            let name = field.name.bind(py);
            let same = key.is(name) || (key.is_exact_instance_of::<PyString>() && key.eq(name)?);
            if !same {
                return Ok(false);
            }
            if let (true, Some(set)) = (field.check_unset, &fields_set) {
                let present = match unset_mask {
                    Some(mask) => mask >> bit & 1 != 0,
                    // SAFETY: `set` is a live exact set.
                    None => match unsafe { ffi::PySet_Contains(set.as_ptr(), name.as_ptr()) } {
                        0 => false,
                        1 => true,
                        _ => return Err(PyErr::fetch(py)),
                    },
                };
                bit += 1;
                // Unset, so omitted; any value but its None default is left to pydantic.
                if !present {
                    if !item.is_none() {
                        return Ok(false);
                    }
                    continue;
                }
            }
            let (Some(key), Some(node)) = (&field.key, &field.node) else {
                continue;
            };
            if !first {
                self.out.push(b',');
            }
            first = false;
            self.out.extend_from_slice(key);
            if !self.node(node, &item, depth + 1)? {
                return Ok(false);
            }
        }
        self.out.push(b'}');
        Ok(true)
    }
}

/// The records as the inside of a JSON array, `{...},{...}`, or None where any of them has to be left to pydantic.
#[pyfunction]
fn dump<'py>(
    py: Python<'py>,
    plan: &Plan,
    records: &Bound<'py, PyList>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let mut writer = Writer::new(py);
    let mut index = 0;
    while index < records.len() {
        if index > 0 {
            writer.out.push(b',');
        }
        if !writer.model(&plan.root, &records.get_item(index)?, 0)? {
            return Ok(None);
        }
        index += 1;
    }
    Ok(Some(PyBytes::new(py, &writer.out)))
}

/// Fills the rows at `positions` of `snapshot` with the records, each written as `dump` writes it, and gives the
/// indexes of the records left to pydantic, whose rows stay missing.
#[pyfunction]
fn fill(
    py: Python<'_>,
    plan: &Plan,
    snapshot: &Bound<'_, PySnapshot>,
    positions: Vec<usize>,
    records: &Bound<'_, PyList>,
) -> PyResult<Vec<usize>> {
    let mut writer = Writer::new(py);
    let (mut written, mut ends, mut declined) = (Vec::new(), Vec::new(), Vec::new());
    for (index, &position) in positions.iter().enumerate() {
        let start = writer.out.len();
        if writer.model(&plan.root, &records.get_item(index)?, 0)? {
            written.push(position);
            ends.push(writer.out.len());
        } else {
            writer.out.truncate(start);
            declined.push(index);
        }
    }
    let out = writer.out;
    let mut snapshot = snapshot.borrow_mut();
    let PySnapshot { store, snapshot } = &mut *snapshot;
    py.detach(|| {
        let mut start = 0;
        let rows = ends
            .iter()
            .map(|&end| Row::from(&out[std::mem::replace(&mut start, end)..end]))
            .collect();
        store.fill(snapshot, &written, rows)
    })
    .map_err(py_err)?;
    Ok(declined)
}

pub fn module(py: Python<'_>) -> PyResult<Bound<'_, PyModule>> {
    // SAFETY: the GIL is held; this loads the C API the datetime accessors above read through.
    unsafe { ffi::PyDateTime_IMPORT() };
    let module = PyModule::new(py, "encode")?;
    module.add_class::<Plan>()?;
    module.add_function(wrap_pyfunction!(compile, &module)?)?;
    module.add_function(wrap_pyfunction!(dump, &module)?)?;
    module.add_function(wrap_pyfunction!(fill, &module)?)?;
    Ok(module)
}
