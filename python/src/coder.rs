//! Decode a file and preserve its encoding when writing the edited payload.
//!
//! ```python
//! from fenriir import Decoded, FileType
//! file = Decoded.load(data, FileType.MAP)
//! world = file.parse()
//! output = file.encode(world.dump())
//! ```

use super::*;
use rpg::coder as core;

#[pyclass(module = "fenriir.rpg.coder")]
pub struct Cursor {
    data: Py<PyBytes>,
    #[pyo3(get)]
    offset: usize,
    #[pyo3(get)]
    is_utf8: bool,
}
impl Cursor {
    fn read<T>(&mut self, py: Python<'_>, f: impl FnOnce(&mut core::Cursor<'_>) -> PyResult<T>) -> PyResult<T> {
        let mut cur = core::Cursor::new(self.data.bind(py).as_bytes(), self.is_utf8);
        cur.seek(self.offset).checked()?;
        let result = f(&mut cur);
        self.offset = cur.offset();
        result
    }
}
pub fn read_cursor<T>(obj: &Arg<'_>, f: impl FnOnce(&mut core::Cursor<'_>) -> PyResult<T>) -> PyResult<T> {
    obj.extract::<PyRefMut<Cursor>>()?.read(obj.py(), f)
}
#[pymethods]
impl Cursor {
    #[new]
    const fn new(data: Py<PyBytes>, is_utf8: bool) -> Self {
        Self {
            data,
            offset: 0,
            is_utf8,
        }
    }
    #[getter]
    fn remaining(&self, py: Python<'_>) -> usize {
        self.data.bind(py).as_bytes().len() - self.offset
    }
    fn seek(&mut self, py: Python<'_>, to: usize) -> PyResult<()> {
        self.read(py, |c| c.seek(to).checked())
    }
    fn skip(&mut self, py: Python<'_>, count: usize) -> PyResult<()> {
        self.read(py, |c| c.skip(count).checked())
    }
    fn peek(&mut self, py: Python<'_>) -> PyResult<Option<u8>> {
        self.read(py, |c| Ok(c.peek()))
    }
    fn is_empty(&self, py: Python<'_>) -> bool {
        self.remaining(py) == 0
    }
    fn expect_u8(&mut self, py: Python<'_>, expected: u8) -> PyResult<()> {
        self.read(py, |c| c.expect_u8(expected, "expected byte").checked())
    }
    fn has_magic(&self, py: Python<'_>, magic: &Arg<'_>) -> PyResult<bool> {
        let size = magic.getattr("bytes")?.len()?;
        let data = &self.data.bind(py).as_bytes()[self.offset..];
        Ok(data.len() >= size && !magic.call_method1("check", (&data[..size],))?.is_none())
    }
    fn verify_magic(&mut self, py: Python<'_>, magic: &Arg<'_>) -> PyResult<()> {
        let data = self.bytes(py, magic.getattr("bytes")?.len()?)?;
        self.is_utf8 = magic
            .call_method1("check", (data,))?
            .extract::<Option<bool>>()?
            .ok_or(fenriir::error::WolfError::BadMagic)
            .checked()?;
        Ok(())
    }
    fn expect(&mut self, py: Python<'_>, expected: &[u8]) -> PyResult<()> {
        self.read(py, |c| c.expect(expected, "expected bytes").checked())
    }
    fn bytes(&mut self, py: Python<'_>, count: usize) -> PyResult<Object> {
        self.read(py, |c| Ok(bytes(py, c.bytes(count).checked()?)))
    }
    fn u8(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.u8().checked()?.into_py_any(py))
    }
    fn u16(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.u16().checked()?.into_py_any(py))
    }
    fn u32(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.u32().checked()?.into_py_any(py))
    }
    fn u64(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.u64().checked()?.into_py_any(py))
    }
    fn read_str(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.read_str().checked()?.into_py_any(py))
    }
    fn read_byte_array(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.read_byte_array().checked()?.into_py_any(py))
    }
    fn read_int_array(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.read_int_array().checked()?.into_py_any(py))
    }
    fn read_string_array(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.read(py, |c| c.read_string_array().checked()?.into_py_any(py))
    }
}
#[pyclass(module = "fenriir.rpg.coder")]
pub struct Sink(pub core::Sink);
#[pymethods]
impl Sink {
    #[new]
    #[pyo3(signature=(is_utf8,capacity=0))]
    fn new(is_utf8: bool, capacity: usize) -> PyResult<Self> {
        let mut sink = core::Sink::new(is_utf8);
        sink.try_reserve(capacity)
            .map_err(|_| pyo3::exceptions::PyMemoryError::new_err("capacity overflow"))?;
        Ok(Self(sink))
    }
    fn reserve(&mut self, additional: usize) -> PyResult<()> {
        self.0
            .try_reserve(additional)
            .map_err(|_| pyo3::exceptions::PyMemoryError::new_err("capacity overflow"))
    }
    #[getter]
    const fn is_utf8(&self) -> bool {
        self.0.is_utf8()
    }
    const fn __len__(&self) -> usize {
        self.0.len()
    }
    fn __bytes__(&self, py: Python<'_>) -> Object {
        bytes(py, self.0.as_slice())
    }
    fn u8(&mut self, value: u8) {
        self.0.u8(value);
    }
    fn u16(&mut self, value: u16) {
        self.0.u16(value);
    }
    fn u32(&mut self, value: u32) {
        self.0.u32(value);
    }
    fn u64(&mut self, value: u64) {
        self.0.u64(value);
    }
    fn bytes(&mut self, value: &[u8]) {
        self.0.bytes(value);
    }
    fn write_str(&mut self, value: &[u8]) {
        self.0.write_str(value);
    }
    fn write_byte_array(&mut self, value: &[u8]) {
        self.0.write_byte_array(value);
    }
    fn write_magic(&mut self, magic: &Arg<'_>) -> PyResult<()> {
        let data = magic.call_method1("encoded", (self.0.is_utf8(),))?;
        self.0.bytes(data.cast::<PyBytes>()?.as_bytes());
        Ok(())
    }
    fn write_int_array(&mut self, values: Vec<u32>) {
        self.0.write_int_array(&values);
    }
    fn write_string_array(&mut self, values: Vec<Vec<u8>>) {
        self.0.write_string_array(&values);
    }
}

#[pyclass(module = "fenriir.rpg.coder", frozen)]
pub struct Decoded(pub core::Decoded<'static>);

#[pymethods]
impl Decoded {
    #[staticmethod]
    #[pyo3(signature=(data,file_type,proj_key=None))]
    fn load(py: Python<'_>, data: &[u8], file_type: &Arg<'_>, proj_key: Option<u16>) -> PyResult<Self> {
        let kind = core::FileType::get(file_type)?;
        Ok(Self(
            py.detach(|| core::Decoded::load(data, kind, proj_key).map(core::Decoded::into_owned))
                .checked()?,
        ))
    }
    #[staticmethod]
    fn load_legacy(py: Python<'_>, data: &[u8], file_type: &Arg<'_>) -> PyResult<Self> {
        let kind = core::FileType::get(file_type)?;
        Ok(Self(
            py.detach(|| core::Decoded::load_legacy(data, kind).map(core::Decoded::into_owned))
                .checked()?,
        ))
    }
    #[getter]
    fn is_pro(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.is_pro().into_py_any(py)
    }
    #[getter]
    fn is_utf8(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.is_utf8().into_py_any(py)
    }
    #[getter]
    fn was_encrypted(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.was_encrypted().into_py_any(py)
    }
    #[getter]
    fn proj_key(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.proj_key().into_py_any(py)
    }
    #[getter]
    fn bytes(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.bytes().into_py_any(py)
    }
    #[getter]
    fn raw(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.raw().into_py_any(py)
    }
    #[getter]
    fn prefix(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.prefix().into_py_any(py)
    }
    #[getter]
    fn file_type(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.file_type().put(py)
    }
    #[getter]
    fn encoding(&self, py: Python<'_>) -> PyResult<Object> {
        core::Step::put_slice(self.0.encoding().steps(), py)
    }
    fn cursor(&self, py: Python<'_>) -> Cursor {
        Cursor::new(PyBytes::new(py, self.0.bytes()).unbind(), self.0.is_utf8())
    }
    fn check_payload(&self, payload: &[u8]) -> PyResult<()> {
        self.0.check_payload(payload).checked()
    }
    fn encode(&self, py: Python<'_>, payload: &[u8]) -> PyResult<Vec<u8>> {
        self.check_payload(payload)?;
        py.detach(|| {
            rpg::encoder::DataFile::new(payload.to_vec(), self.0.encoding().clone())
                .with_prefix(self.0.prefix().to_vec())
                .finish()
        })
        .checked()
    }
    /// Materialize an editable record. A database requires its decoded project.
    #[pyo3(signature=(project=None))]
    fn parse(&self, py: Python<'_>, project: Option<&Self>) -> PyResult<Object> {
        use core::FileType;
        let data = &self.0;
        match data.file_type() {
            FileType::Map => py
                .detach(|| rpg::map::Map::parse(&mut data.cursor()))
                .checked()?
                .put(py),
            FileType::GameDat => py
                .detach(|| rpg::game_dat::GameDat::parse(&mut data.cursor(), data.was_encrypted()))
                .checked()?
                .put(py),
            FileType::CommonEvent => py
                .detach(|| rpg::common_events::CommonEvents::parse(&mut data.cursor()))
                .checked()?
                .put(py),
            FileType::DataBase | FileType::TileSetData => {
                let project = project.ok_or_else(|| invalid("a paired project is required"))?;
                py.detach(|| {
                    rpg::database::Database::parse(&mut data.cursor(), &mut project.0.cursor(), data.was_encrypted())
                })
                .checked()?
                .put(py)
            }
            FileType::Project => Err(invalid("parse the database with its project")),
        }
    }
}
#[pyfunction]
pub fn encode(py: Python<'_>, payload: &[u8], prefix: &[u8], steps: &Arg<'_>) -> PyResult<Vec<u8>> {
    let steps = Vec::get(steps)?;
    for step in &steps {
        if let core::Step::V3_3 { seed_indices } = step {
            check_seeds(*seed_indices)?;
        }
    }
    let encoding = core::Encoding::from_steps(steps);
    py.detach(|| {
        rpg::encoder::DataFile::new(payload.to_vec(), encoding)
            .with_prefix(prefix.to_vec())
            .finish()
    })
    .checked()
}
pub fn read_database(py: Python<'_>, data: &Arg<'_>, project: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    let mut dat = data.extract::<PyRefMut<Cursor>>()?;
    let mut proj = project.extract::<PyRefMut<Cursor>>()?;
    let mut a = core::Cursor::new(dat.data.bind(py).as_bytes(), dat.is_utf8);
    let mut b = core::Cursor::new(proj.data.bind(py).as_bytes(), proj.is_utf8);
    a.seek(dat.offset).checked()?;
    b.seek(proj.offset).checked()?;
    let result = rpg::database::Database::parse(&mut a, &mut b, was_encrypted)
        .checked()?
        .put(py)?;
    (dat.offset, proj.offset) = (a.offset(), b.offset());
    Ok(result)
}

pub fn check_seeds(indices: [usize; 3]) -> PyResult<()> {
    if indices.into_iter().any(|i| i >= crypt::datadecrypt::CRYPT_HEADER_SIZE) {
        return Err(invalid("seed index outside the header"));
    }
    Ok(())
}
