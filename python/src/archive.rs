//! Open archives, read entries and rebuild the directory tree.
//!
//! ```python
//! from fenriir import Archive
//! archive = Archive.open(data)
//! for entry in archive.entries:
//!     print(entry.path, entry.size)
//! ```

use super::*;
use dxa::{builder, header};

impl Model for builder::Node {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        if obj.is_instance(class!(obj.py(), File))? {
            Ok(Self::File(builder::File::get(obj)?))
        } else if obj.is_instance(class!(obj.py(), Dir))? {
            Ok(Self::Dir(builder::Dir::get(obj)?))
        } else {
            Err(PyTypeError::new_err("expected File or Dir"))
        }
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        match self {
            Self::File(file) => file.put(py),
            Self::Dir(dir) => dir.put(py),
        }
    }
}

fn known(py: Python<'_>, key: &dxa::detect::KnownKey) -> PyResult<Object> {
    Ok(class!(py, KnownKey)
        .call1((key.name, key.crypt_version, key.generation.put(py)?, key.key))?
        .unbind())
}
fn detected(py: Python<'_>, found: dxa::detect::Detected<'_>) -> PyResult<Object> {
    match found {
        dxa::detect::Detected::Known(key) => known(py, key),
        dxa::detect::Detected::Custom(key) => Ok(bytes(py, key)),
        dxa::detect::Detected::NeedsProKey { crypt_version } => crypt_version.into_py_any(py),
    }
}
pub fn keys(items: Option<&Arg<'_>>) -> PyResult<Vec<Vec<u8>>> {
    items.map_or_else(|| Ok(Vec::new()), Vec::get)
}
#[pyfunction]
pub fn known_keys(py: Python<'_>) -> PyResult<Vec<Object>> {
    dxa::detect::KNOWN_KEYS.iter().map(|key| known(py, key)).collect()
}
#[pyfunction]
pub fn key_for(py: Python<'_>, version: u16) -> PyResult<Option<Object>> {
    dxa::detect::key_for(version).map(|key| known(py, key)).transpose()
}
#[pyfunction]
pub fn crypt_version(data: &[u8]) -> PyResult<u16> {
    dxa::detect::crypt_version(data).checked()
}
#[pyfunction(signature=(data,extra_keys=None))]
pub fn detect(py: Python<'_>, data: &[u8], extra_keys: Option<&Arg<'_>>) -> PyResult<Object> {
    let keys = keys(extra_keys)?;
    let refs = keys.iter().map(Vec::as_slice).collect::<Vec<_>>();
    detected(py, py.detach(|| dxa::detect::detect(data, &refs)).checked()?)
}
#[pyclass(module = "fenriir.dxa", frozen)]
pub struct Archive {
    inner: dxa::Archive<'static>,
    #[pyo3(get)]
    detected: Option<Object>,
}
#[pymethods]
impl Archive {
    #[getter]
    const fn version(&self) -> u16 {
        self.inner.version()
    }
    #[getter]
    const fn data_start(&self) -> u64 {
        self.inner.data_start()
    }
    #[staticmethod]
    #[pyo3(signature=(data,key=None,*,extra_keys=None))]
    fn open(py: Python<'_>, data: &[u8], key: Option<&[u8]>, extra_keys: Option<&Arg<'_>>) -> PyResult<Self> {
        if let Some(key) = key {
            if extra_keys.is_some() {
                return Err(invalid("choose key or extra_keys"));
            }
            return Ok(Self {
                inner: py.detach(|| dxa::Archive::open_owned(data.to_vec(), key)).checked()?,
                detected: None,
            });
        }
        let keys = keys(extra_keys)?;
        let refs = keys.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let (inner, found) = py.detach(|| dxa::detect::open_owned(data.to_vec(), &refs)).checked()?;
        Ok(Self {
            inner,
            detected: Some(detected(py, found)?),
        })
    }
    #[getter]
    fn head(&self, py: Python<'_>) -> PyResult<Object> {
        self.inner.head().put(py)
    }
    #[getter]
    fn generation(&self, py: Python<'_>) -> PyResult<Object> {
        self.inner.generation().put(py)
    }
    #[getter]
    const fn char_code_format(&self) -> u32 {
        self.inner.char_code_format()
    }
    #[getter]
    fn entries(slf: Py<Self>, py: Python<'_>) -> Vec<Entry> {
        (0..slf.get().inner.entries().len())
            .map(|index| Entry {
                archive: slf.clone_ref(py),
                index,
            })
            .collect()
    }
    fn read(slf: &Bound<'_, Self>, entry: &Entry) -> PyResult<Vec<u8>> {
        entry.read_from(slf, false)
    }
    fn read_raw(slf: &Bound<'_, Self>, entry: &Entry) -> PyResult<Vec<u8>> {
        entry.read_from(slf, true)
    }
    fn rebuild(&self, py: Python<'_>) -> PyResult<Builder> {
        Ok(Builder(Some(py.detach(|| self.inner.rebuild()).checked()?)))
    }
}
#[pyclass(module = "fenriir.dxa", frozen)]
pub struct Entry {
    archive: Py<Archive>,
    index: usize,
}
impl Entry {
    fn inner(&self) -> &dxa::Entry {
        &self.archive.get().inner.entries()[self.index]
    }
    fn read_from(&self, archive: &Bound<'_, Archive>, raw: bool) -> PyResult<Vec<u8>> {
        if !archive.is(&self.archive) {
            return Err(invalid("entry belongs to another archive"));
        }
        let arc = &archive.get().inner;
        archive
            .py()
            .detach(|| {
                if raw {
                    arc.read_raw(self.inner())
                } else {
                    arc.read(self.inner())
                }
            })
            .checked()
    }
}
#[pymethods]
impl Entry {
    #[getter]
    fn path(&self, py: Python<'_>) -> Object {
        bytes(py, &self.inner().path)
    }
    #[getter]
    fn size(&self) -> u64 {
        self.inner().size
    }
    #[getter]
    fn head(&self, py: Python<'_>) -> PyResult<Object> {
        self.inner().head().put(py)
    }
    #[getter]
    fn compressed_sizes(&self) -> (Option<u64>, Option<u64>) {
        self.inner().compressed_sizes()
    }
}
#[pyclass(module = "fenriir.dxa.builder")]
pub struct Builder(Option<builder::Builder>);
impl Builder {
    fn take(&mut self) -> PyResult<builder::Builder> {
        self.0
            .take()
            .ok_or_else(|| PyRuntimeError::new_err("builder already finished"))
    }
    fn inner(&mut self) -> PyResult<&mut builder::Builder> {
        self.0
            .as_mut()
            .ok_or_else(|| PyRuntimeError::new_err("builder already finished"))
    }
}
#[pymethods]
impl Builder {
    #[new]
    fn new(generation: &Arg<'_>) -> PyResult<Self> {
        Ok(Self(Some(builder::Builder::new(header::Generation::get(generation)?))))
    }
    fn key(&mut self, key: &[u8]) -> PyResult<()> {
        self.0 = Some(self.take()?.key(key));
        Ok(())
    }
    fn crypt_version(&mut self, version: u16) -> PyResult<()> {
        self.0 = Some(self.take()?.crypt_version(version));
        Ok(())
    }
    #[getter]
    fn options(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.inner()?.encode_options().put(py)
    }
    #[setter]
    fn set_options(&mut self, value: &Arg<'_>) -> PyResult<()> {
        let opts = builder::Options::get(value)?;
        self.0 = Some(self.take()?.options(opts));
        Ok(())
    }
    /// Editable snapshot. Assign it back to builder.root to commit changes.
    #[getter]
    fn root(&mut self, py: Python<'_>) -> PyResult<Object> {
        self.inner()?.root.put(py)
    }
    #[setter]
    fn set_root(&mut self, value: &Arg<'_>) -> PyResult<()> {
        value
            .py()
            .import("fenriir.dxa.builder")?
            .getattr("_check_tree")?
            .call1((value,))?;
        self.inner()?.set_root(builder::Dir::get(value)?);
        Ok(())
    }
    fn insert(&mut self, path: &[u8], data: Vec<u8>) -> PyResult<()> {
        self.inner()?.insert(path, data).checked()
    }
    fn replace(&mut self, path: &[u8], data: Vec<u8>) -> PyResult<bool> {
        Ok(self.inner()?.replace(path, data))
    }
    fn set_meta(&mut self, path: &[u8], attributes: u64, time: [u64; 3]) -> PyResult<()> {
        self.inner()?
            .node_mut(path)
            .ok_or_else(|| PyIndexError::new_err("unknown archive path"))?
            .set_meta(attributes, time);
        Ok(())
    }
    /// Consume the builder and return the packed archive.
    fn finish(&mut self, py: Python<'_>) -> PyResult<Vec<u8>> {
        let builder = self.take()?;
        py.detach(|| builder.finish()).checked()
    }
}

pub fn parse_name(py: Python<'_>, table: &[u8], at: usize) -> PyResult<Object> {
    let name = header::Name::parse(table, at).checked()?;
    Ok(class!(py, Name).call1((name.original, name.upper))?.unbind())
}
#[pyfunction]
pub fn write_name(original: &[u8], upper: &[u8]) -> PyResult<Vec<u8>> {
    if upper.len() != original.len() || original.len() >= 4 * usize::from(u16::MAX) {
        return Err(invalid("invalid archive name lengths"));
    }
    let mut data = Vec::new();
    header::write_name(&mut data, original, upper);
    Ok(data)
}
#[pyfunction]
pub fn directory_parse(table: &[u8], at: usize, generation: &Arg<'_>) -> PyResult<(u64, u64, u64, u64)> {
    let dir = header::Directory::parse(table, at, header::Generation::get(generation)?).checked()?;
    Ok((
        dir.directory_address,
        dir.parent_directory_address,
        dir.file_head_num,
        dir.file_head_address,
    ))
}
#[pyfunction]
pub fn directory_write(generation: &Arg<'_>, fields: [u64; 4], target: &Arg<'_>) -> PyResult<(bool, Vec<u8>)> {
    let [a, b, c, d] = fields;
    let dir = header::Directory::new(header::Generation::get(generation)?, a, b, c, d);
    Ok((dir.is_root(), dir.write(header::Generation::get(target)?)))
}
