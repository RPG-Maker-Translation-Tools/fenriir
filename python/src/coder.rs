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
            FileType::DataBase => {
                let project = project.ok_or_else(|| invalid("a paired project is required"))?;
                py.detach(|| {
                    rpg::database::Database::parse(&mut data.cursor(), &mut project.0.cursor(), data.was_encrypted())
                })
                .checked()?
                .put(py)
            }
            FileType::Project => Err(invalid("parse the database with its project")),
            FileType::TileSetData => Err(invalid("a tileset has no parser")),
        }
    }
}
#[pyfunction]
pub fn encode(py: Python<'_>, payload: &[u8], prefix: &[u8], steps: &Arg<'_>) -> PyResult<Vec<u8>> {
    let steps = Vec::get(steps)?;
    let encoding = core::Encoding::from_steps(steps);
    py.detach(|| {
        rpg::encoder::DataFile::new(payload.to_vec(), encoding)
            .with_prefix(prefix.to_vec())
            .finish()
    })
    .checked()
}
