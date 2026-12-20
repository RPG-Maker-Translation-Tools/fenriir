//! The data files of a game, held in memory.
//!
//! A browser or a Node program has no game folder for the library to walk, so the files come from
//! the caller: out of an archive, or one at a time for a game that ships unpacked. What this adds
//! over decoding them one by one is what the Rust crate's own `DataFiles` adds - it knows which kind
//! of file each is, pairs a database's `.dat` with its `.project`, and builds the `.wolfx`
//! dictionary out of every script.
//!
//! ```js
//! const files = new api.DataFiles();
//! files.addArchive(archive);
//! const dictionary = files.wolfxDictionary();
//! dictionary.free();
//! files.free();
//! ```

use crate::{
    archive::Archive,
    data::{Decoded, FileType},
    error::{Failure, Result},
    wolfx::Dictionary,
};
use fenriir::{
    game::{self, DataFiles as CoreDataFiles, GameError, classify},
    rpg::coder::FileType as CoderFileType,
};
use std::{ffi::OsStr, path::Path};
use wasm_bindgen::prelude::*;

/// Which kind of data file an archive entry's name makes it, or `undefined` when it is not one.
/// `name` is the entry path, `/`- or `\`-separated.
#[wasm_bindgen(js_name = classify)]
pub fn classify_name(name: &str) -> Option<FileType> {
    classify(name).map(FileType::from)
}

/// The `.project` path that pairs with a database `.dat` path.
#[wasm_bindgen(js_name = projectName)]
pub fn project_name(dat_name: &str) -> String {
    game::project_name(dat_name)
}

/// Extract the file name from a path that may use `/` or `\` (since `wasm32`'s `std::path::Path`
/// only splits on `/`).
fn path_basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether a path names one of the files Wolf Pro hides its archive key in (any extension). Those
/// are the files an extractor must not try to unpack.
#[wasm_bindgen(js_name = isCarrier)]
pub fn is_carrier(path: &str) -> bool {
    game::is_carrier(Path::new(path_basename(path)))
}

/// A failure of the game layer: a data file's own error keeps its file name.
fn game_failure(err: GameError) -> Failure {
    match err {
        GameError::Data { path, source } => Failure::from(source).in_file(&path),
        other => Failure::invalid(&other.to_string()),
    }
}

/// Every data file of a game - maps, databases, common events, `Game.dat` - kept by name in order.
/// Call `free()` when done.
#[wasm_bindgen]
#[derive(Default)]
pub struct DataFiles {
    inner: CoreDataFiles,
}

impl DataFiles {
    fn at(&self, index: usize) -> Result<&(String, CoderFileType, Vec<u8>)> {
        self.inner
            .raw()
            .get(index)
            .ok_or_else(|| Failure::out_of_range("data file index out of range"))
    }

    /// [`game::decode_file`], so a `.project` gets its key and a tileset its generation.
    fn decode_at(&self, index: usize) -> Result<Decoded> {
        let (name, _, _) = self.at(index)?;
        game::decode_file(self.inner.raw(), index)
            .map(|decoded| Decoded::from_coder(decoded.into_owned()))
            .map_err(|err| Failure::from(err).in_file(name))
    }
}

#[wasm_bindgen]
impl DataFiles {
    /// An empty set.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a data file. Returns `false` for a name that is not one, and for one an archive already holds. A file of
    /// the same name, ignoring case, is replaced.
    pub fn add(&mut self, name: &str, bytes: Vec<u8>) -> bool {
        self.inner.add(name, bytes)
    }

    /// Add the data files of an opened archive, the way the game loads them: under the archive's
    /// name unless it is the data archive, and overriding a file of the same name.
    #[wasm_bindgen(js_name = addArchive)]
    pub fn add_archive(&mut self, archive: &Archive, archive_name: Option<String>) -> Result<usize> {
        let folder = archive_name
            .as_deref()
            .and_then(|name| game::archive_folder(Path::new(path_basename(name))))
            .map(OsStr::to_string_lossy);
        Ok(self.inner.add_archive(archive.dxa(), folder.as_deref())?)
    }

    #[wasm_bindgen(getter)]
    pub fn count(&self) -> usize {
        self.inner.raw().len()
    }

    /// File number `index`'s path within the game.
    pub fn name(&self, index: usize) -> Result<String> {
        Ok(self.at(index)?.0.clone())
    }

    /// What kind of data file number `index` is.
    #[wasm_bindgen(js_name = fileType)]
    pub fn file_type(&self, index: usize) -> Result<FileType> {
        Ok(self.at(index)?.1.into())
    }

    /// File number `index`'s bytes exactly as they were stored, still encrypted.
    pub fn raw(&self, index: usize) -> Result<Vec<u8>> {
        Ok(self.at(index)?.2.clone())
    }

    /// Decode file number `index`. A `.project` is decoded with the key its paired `.dat` carries,
    /// as the Rust crate's `decode_all` does.
    pub fn decode(&self, index: usize) -> Result<Decoded> {
        self.decode_at(index)
    }

    /// Parse file number `index` into a JavaScript object: a map, the common events, `Game.dat`, or
    /// a database (whose `.project` is found and decoded for you). A `.project` on its own and a
    /// tileset are rejected with code `OutOfRange`.
    pub fn parse(&self, index: usize) -> Result<JsValue> {
        let (_, file_type, _) = self.at(index)?;

        match file_type {
            CoderFileType::DataBase => {
                let (dat, project) = self
                    .inner
                    .decode_database(index)
                    .ok_or_else(|| Failure::out_of_range("a database needs its .project file"))?
                    .map_err(game_failure)?;
                Decoded::parse_database(
                    &Decoded::from_coder(dat.into_owned()),
                    &Decoded::from_coder(project.into_owned()),
                )
            }
            CoderFileType::Project | CoderFileType::TileSetData => Err(Failure::out_of_range(
                "a .project is read with its .dat, and a tileset has no parser",
            )),
            _ => self.decode_at(index)?.parse(),
        }
    }

    /// Build a `.wolfx` dictionary out of every map and common event among the files.
    #[wasm_bindgen(js_name = wolfxDictionary)]
    pub fn wolfx_dictionary(&self) -> Result<Dictionary> {
        let dictionary = self.inner.wolfx_dictionary().map_err(game_failure)?;
        Ok(Dictionary::from_core(dictionary))
    }
}
