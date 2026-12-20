//! Discover a game and decode its data files together.
//!
//! ```python
//! from fenriir import DataFiles, Game
//! files = DataFiles.load(Game.open("Game"))
//! print([file.name for file in files.decode_all()])
//! ```

use super::*;
use crate::{archive::keys, coder::Decoded};
use rpg::coder::FileType;
use std::path::PathBuf;

impl<T> ResultExt<T> for Result<T, game::GameError> {
    fn checked(self) -> PyResult<T> {
        self.map_err(|err| {
            Python::attach(|py| -> PyResult<PyErr> {
                use game::GameError as Error;
                let exception = py
                    .import("fenriir.error")?
                    .getattr("GameError")?
                    .call1((err.to_string(),))?;
                let (kind, path, cause) = match err {
                    Error::Io { path, source } => ("Io", path, Some(PyErr::from(source))),
                    Error::Archive { path, source } => ("Archive", path, Err::<(), _>(source).checked().err()),
                    Error::Pro { path, source } => ("Pro", path, Err::<(), _>(source).checked().err()),
                    Error::Data { path, source } => ("Data", path.into(), Err::<(), _>(source).checked().err()),
                    Error::Collision(path) => ("Collision", path.into(), None),
                    Error::UnsafePath(path) => ("UnsafePath", path.into(), None),
                    Error::NotAGame(path) => ("NotAGame", path, None),
                };
                exception.setattr("kind", kind)?;
                exception.setattr("path", path)?;
                let error = PyErr::from_value(exception);
                error.set_cause(py, cause);
                Ok(error)
            })
            .unwrap_or_else(|e| e)
        })
    }
}
fn with_keys<T: Send>(
    py: Python<'_>,
    extra: Option<&Arg<'_>>,
    f: impl FnOnce(&[&[u8]]) -> Result<T, game::GameError> + Send,
) -> PyResult<T> {
    let keys = keys(extra)?;
    py.detach(move || f(&keys.iter().map(Vec::as_slice).collect::<Vec<_>>()))
        .checked()
}
#[pyclass(module = "fenriir.game", frozen)]
pub struct Game(game::Game);
#[pymethods]
impl Game {
    #[staticmethod]
    fn open(py: Python<'_>, root: PathBuf) -> PyResult<Self> {
        py.detach(|| game::Game::open(root)).checked().map(Self)
    }
    #[getter]
    fn root(&self) -> PathBuf {
        self.0.root().to_owned()
    }
    #[getter]
    fn data_folder(&self) -> PathBuf {
        self.0.data_folder().to_owned()
    }
    #[getter]
    fn archives(&self) -> &[PathBuf] {
        self.0.archives()
    }
    #[getter]
    fn data_archives(&self) -> Vec<&std::path::Path> {
        self.0.data_archives().collect()
    }
    #[getter]
    fn has_executable(&self) -> bool {
        self.0.has_executable()
    }
    #[getter]
    fn is_pro(&self) -> bool {
        self.0.is_pro()
    }
    #[getter]
    fn carrier(&self) -> Option<&std::path::Path> {
        self.0.carrier()
    }
    fn pro_archive_key(&self, py: Python<'_>) -> PyResult<Object> {
        py.detach(|| self.0.pro_archive_key().transpose()).checked()?.put(py)
    }
    #[staticmethod]
    #[pyo3(signature=(path,extra_keys=None))]
    fn read_archive(py: Python<'_>, path: PathBuf, extra_keys: Option<&Arg<'_>>) -> PyResult<(Vec<u8>, Object)> {
        let (data, key) = with_keys(py, extra_keys, |keys| game::Game::read_archive(&path, keys))?;
        Ok((data, bytes(py, key.as_bytes())))
    }
    #[pyo3(signature=(out_dir,extra_keys=None))]
    fn extract_all(&self, py: Python<'_>, out_dir: PathBuf, extra_keys: Option<&Arg<'_>>) -> PyResult<usize> {
        with_keys(py, extra_keys, |keys| self.0.extract_all(out_dir, keys))
    }
}
#[pyclass(module = "fenriir.game", frozen)]
pub struct DataFiles(game::DataFiles);
#[pymethods]
impl DataFiles {
    #[staticmethod]
    #[pyo3(signature=(game,extra_keys=None))]
    fn load(py: Python<'_>, game: &Game, extra_keys: Option<&Arg<'_>>) -> PyResult<Self> {
        with_keys(py, extra_keys, |keys| game::DataFiles::load(&game.0, keys)).map(Self)
    }
    #[getter]
    fn raw(&self, py: Python<'_>) -> PyResult<Object> {
        let list = PyList::empty(py);
        for (name, kind, data) in self.0.raw() {
            list.append((name, kind.put(py)?, bytes(py, data)))?;
        }
        Ok(list.into_any().unbind())
    }
    fn wolfx_dictionary(&self, py: Python<'_>) -> PyResult<Object> {
        py.detach(|| self.0.wolfx_dictionary()).checked()?.put(py)
    }
    /// Decode file number `index` of [`Self::raw`], pairing a `.project` with its `.dat` and applying the tileset rule.
    fn decode(&self, py: Python<'_>, index: usize) -> PyResult<Decoded> {
        if index >= self.0.raw().len() {
            return Err(PyIndexError::new_err("file index"));
        }
        Ok(Decoded(
            py.detach(|| game::decode_file(self.0.raw(), index).map(rpg::coder::Decoded::into_owned))
                .checked()?,
        ))
    }
    fn decode_all(&self, py: Python<'_>) -> PyResult<Vec<Object>> {
        let class = class!(py, DecodedFile);
        py.detach(|| self.0.decode_all())
            .checked()?
            .into_iter()
            .map(|file| {
                Ok(class
                    .call1((
                        file.name,
                        file.file_type.put(py)?,
                        Decoded(file.decoded.into_owned()),
                        file.raw,
                    ))?
                    .unbind())
            })
            .collect()
    }
}
#[pyfunction]
pub fn project_name(dat_name: &str) -> String {
    game::project_name(dat_name)
}
#[pyfunction]
pub fn entry_name(path: &[u8], code_page: u32) -> String {
    game::entry_name(path, code_page)
}
#[pyfunction]
pub fn classify(py: Python<'_>, name: &str) -> PyResult<Object> {
    game::classify(name).put(py)
}
#[pyfunction]
pub fn archive_folder(path: PathBuf) -> Option<PathBuf> {
    game::archive_folder(&path).map(PathBuf::from)
}
#[pyfunction]
pub fn is_carrier(path: PathBuf) -> bool {
    game::is_carrier(&path)
}
#[pyfunction]
pub fn project_index(files: &Arg<'_>, dat_name: &str) -> PyResult<Option<usize>> {
    let py = files.py();
    for (index, item) in files.try_iter()?.enumerate() {
        let (name, kind, _) = item?.extract::<(String, Object, Object)>()?;
        if game::is_project_for(&name, FileType::get(kind.bind(py))?, dat_name) {
            return Ok(Some(index));
        }
    }
    Ok(None)
}
#[pyfunction]
pub fn project_key_for(py: Python<'_>, files: &Arg<'_>, project: &str) -> PyResult<Option<u16>> {
    for item in files.try_iter()? {
        let (name, kind, raw) = item?.extract::<(String, Object, Object)>()?;
        if game::is_dat_of(&name, FileType::get(kind.bind(py))?, project) {
            let data: Vec<u8> = raw.bind(py).extract()?;
            return Ok(py.detach(|| game::dat_project_key(&data)));
        }
    }
    Ok(None)
}
#[pyfunction]
pub fn parse_game_dat(py: Python<'_>, name: &str, decoded: &Decoded) -> PyResult<Object> {
    py.detach(|| game::parse_game_dat(name, &decoded.0)).checked()?.put(py)
}
#[pyfunction]
pub fn parse_map(py: Python<'_>, name: &str, decoded: &Decoded) -> PyResult<Object> {
    py.detach(|| game::parse_map(name, &decoded.0)).checked()?.put(py)
}
#[pyfunction]
pub fn parse_common_events(py: Python<'_>, name: &str, decoded: &Decoded) -> PyResult<Object> {
    py.detach(|| game::parse_common_events(name, &decoded.0))
        .checked()?
        .put(py)
}
#[pyfunction]
pub fn parse_database(py: Python<'_>, name: &str, dat: &Decoded, project: &Decoded) -> PyResult<Object> {
    py.detach(|| game::parse_database(name, &dat.0, &project.0))
        .checked()?
        .put(py)
}
#[pyfunction]
pub fn wolfx_dictionary(py: Python<'_>, decoded: &Arg<'_>) -> PyResult<Object> {
    let mut items = Vec::new();
    for item in decoded.try_iter()? {
        let item = item?;
        let file_type = FileType::get(&item.getattr("file_type")?)?;
        if !matches!(file_type, FileType::Map | FileType::CommonEvent) {
            continue;
        }
        let name = item.getattr("name")?.extract::<String>()?;
        let data = item.getattr("decoded")?.extract::<Py<Decoded>>()?;
        items.push((name, file_type, data));
    }
    let dict = py
        .detach(|| {
            game::wolfx_dictionary_of(
                items
                    .iter()
                    .map(|(name, file_type, data)| (name.as_str(), *file_type, &data.get().0)),
            )
        })
        .checked()?;
    dict.put(py)
}
