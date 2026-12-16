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
fn input_entries(items: &Arg<'_>) -> PyResult<Vec<(String, FileType, Object)>> {
    let py = items.py();
    items
        .try_iter()?
        .map(|item| {
            let (name, kind, data) = item?.extract::<(String, Object, Object)>()?;
            Ok((name, FileType::get(kind.bind(py))?, data))
        })
        .collect()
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
    let wanted = game::project_name(dat_name);
    let py = files.py();
    for (index, item) in files.try_iter()?.enumerate() {
        let (name, kind, _) = item?.extract::<(String, Object, Object)>()?;
        if FileType::get(kind.bind(py))? == FileType::Project && name.eq_ignore_ascii_case(&wanted) {
            return Ok(Some(index));
        }
    }
    Ok(None)
}
#[pyfunction]
pub fn project_key_for(py: Python<'_>, files: &Arg<'_>, project: &str) -> PyResult<Option<u16>> {
    for item in files.try_iter()? {
        let (name, kind, raw) = item?.extract::<(String, Object, Object)>()?;
        if FileType::get(kind.bind(py))? == FileType::DataBase
            && game::project_name(&name).eq_ignore_ascii_case(project)
        {
            let data: Vec<u8> = raw.bind(py).extract()?;
            return Ok(py.detach(|| {
                rpg::coder::Decoded::load(&data, FileType::DataBase, None)
                    .ok()
                    .and_then(|decoded| decoded.proj_key())
            }));
        }
    }
    Ok(None)
}
#[pyfunction]
pub fn decode_file(py: Python<'_>, files: &Arg<'_>, index: usize) -> PyResult<Decoded> {
    let entries = input_entries(files)?;
    let (name, file_type, raw) = entries
        .get(index)
        .ok_or_else(|| PyIndexError::new_err("file index"))?;
    let bytes: Vec<u8> = raw.bind(py).extract()?;

    let proj_key = if *file_type == FileType::Project {
        match entries.iter().find(|(entry_name, kind, _)| {
            *kind == FileType::DataBase && game::project_name(entry_name).eq_ignore_ascii_case(name)
        }) {
            Some((_, _, dat_raw)) => {
                let dat_bytes: Vec<u8> = dat_raw.bind(py).extract()?;
                py.detach(|| {
                    rpg::coder::Decoded::load(&dat_bytes, FileType::DataBase, None)
                        .ok()
                        .and_then(|decoded| decoded.proj_key())
                })
            }
            None => None,
        }
    } else {
        None
    };

    let file_type = *file_type;
    let decoded = py.detach(|| {
        rpg::coder::Decoded::load(&bytes, file_type, proj_key).map(rpg::coder::Decoded::into_owned)
    });
    if file_type == FileType::TileSetData && decoded.as_ref().map_or(true, rpg::coder::Decoded::is_pro) {
        let mut has_siblings = false;
        let mut is_pro = false;
        for (_, kind, sibling_raw) in &entries {
            if matches!(kind, FileType::Project | FileType::TileSetData) {
                continue;
            }
            let sibling_bytes: Vec<u8> = sibling_raw.bind(py).extract()?;
            let sibling_kind = *kind;
            if let Ok(sibling) = py.detach(|| rpg::coder::Decoded::load(&sibling_bytes, sibling_kind, None)) {
                has_siblings = true;
                if sibling.is_pro() {
                    is_pro = true;
                    break;
                }
            }
        }
        if has_siblings && !is_pro {
            return Ok(Decoded(
                py.detach(|| rpg::coder::Decoded::load_legacy(&bytes, file_type).map(rpg::coder::Decoded::into_owned))
                    .checked()?,
            ));
        }
    }
    Ok(Decoded(decoded.checked()?))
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
        .detach(|| -> Result<wolfx::Dictionary, game::GameError> {
            let mut dict = wolfx::Dictionary::new();
            for (name, file_type, data) in &items {
                match file_type {
                    FileType::Map => {
                        let map = game::parse_map(name, &data.get().0)?;
                        dict.harvest(map.events.iter().flat_map(|e| &e.pages).flat_map(|p| &p.commands));
                    }
                    FileType::CommonEvent => {
                        let events = game::parse_common_events(name, &data.get().0)?;
                        dict.harvest(events.events.iter().flat_map(|e| &e.commands));
                    }
                    _ => {}
                }
            }
            Ok(dict)
        })
        .checked()?;
    dict.put(py)
}
