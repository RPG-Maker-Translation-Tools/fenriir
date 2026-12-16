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
    game::{self, classify},
    rpg::coder::FileType as CoderFileType,
};
use std::{collections::BTreeSet, ffi::OsStr, path::Path};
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

/// Every data file of a game - maps, databases, common events, `Game.dat` - kept by name in order.
/// Call `free()` when done.
#[wasm_bindgen]
pub struct DataFiles {
    files: Vec<(String, CoderFileType, Vec<u8>)>,
    /// The lowercased names already present in `files`.
    seen: BTreeSet<String>,
    /// The lowercased names that came out of an archive, which a loose file does not displace.
    packed: BTreeSet<String>,
}

impl DataFiles {
    fn at(&self, index: usize) -> Result<&(String, CoderFileType, Vec<u8>)> {
        self.files
            .get(index)
            .ok_or_else(|| Failure::out_of_range("data file index out of range"))
    }

    /// The key a `.project` needs, from the `.dat` that pairs with it.
    fn decode_at(&self, index: usize) -> Result<Decoded> {
        let (name, _, _) = self.at(index)?;
        game::decode_file(&self.files, index)
            .map(|decoded| Decoded::from_coder(decoded.into_owned()))
            .map_err(|err| Failure::from(err).in_file(name))
    }
}

#[wasm_bindgen]
impl DataFiles {
    /// An empty set.
    #[wasm_bindgen(constructor)]
    pub fn new() -> DataFiles {
        Self {
            files: Vec::new(),
            seen: BTreeSet::new(),
            packed: BTreeSet::new(),
        }
    }

    /// Add a data file read from disk, for a game that ships unpacked. `name` is its path within
    /// the game's data folder (`MapData/Map001.mps`), which is how its kind is told. Returns false,
    /// adding nothing, when the name is not that of a data file or an archive has already given
    /// that file: the packed copy is the one the game reads.
    pub fn add(&mut self, name: &str, bytes: Vec<u8>) -> bool {
        let Some(file_type) = classify(name) else { return false };
        let normalized = name.replace('\\', "/");
        let lower = normalized.to_ascii_lowercase();
        if self.packed.contains(&lower) {
            return false;
        }
        if !self.seen.insert(lower) {
            let exact = self
                .files
                .partition_point(|(existing, ..)| existing.as_str() < normalized.as_str());
            if let Some(slot) = self.files.get_mut(exact)
                && slot.0 == normalized
            {
                slot.1 = file_type;
                slot.2 = bytes;
                return true;
            }
            self.files
                .retain(|(existing, ..)| !existing.eq_ignore_ascii_case(&normalized));
        }

        // After any file that sorts equal, so the order stays what a stable sort would make it.
        let at = self
            .files
            .partition_point(|(existing, ..)| existing.as_str() <= normalized.as_str());
        self.files.insert(at, (normalized, file_type, bytes));
        true
    }

    /// Add every data file in an archive, reading it out, in place of any file of the same name.
    /// Returns how many were added. Nothing changes when one of them cannot be read.
    ///
    /// `archiveName` is the archive's file name, for a game with an archive per folder: the files
    /// of `BasicData.wolf` are then named under `BasicData/`, as loose files are. Leave it out, or
    /// pass `Data.wolf`, for an archive that holds the whole data folder.
    #[wasm_bindgen(js_name = addArchive)]
    pub fn add_archive(&mut self, archive: &Archive, archive_name: Option<String>) -> Result<usize> {
        let folder = archive_name
            .as_deref()
            .and_then(|name| game::archive_folder(Path::new(path_basename(name))))
            .map(OsStr::to_string_lossy);
        let mut found = Vec::new();
        let mut names = BTreeSet::new();

        for entry in archive.dxa().entries() {
            let name = game::entry_name(&entry.path, archive.dxa().char_code_format());
            let Some(file_type) = classify(&name) else { continue };
            let name = match &folder {
                Some(folder) => format!("{folder}/{name}"),
                None => name,
            };
            names.insert(name.to_ascii_lowercase());
            found.push((name, file_type, archive.dxa().read(entry)?));
        }

        let added = found.len();
        self.files
            .retain(|(name, ..)| !names.contains(&name.to_ascii_lowercase()));
        self.files.append(&mut found);
        self.files.sort_by(|a, b| a.0.cmp(&b.0));
        self.seen.extend(names.iter().cloned());
        self.packed.append(&mut names);
        Ok(added)
    }

    /// How many data files there are.
    #[wasm_bindgen(getter)]
    pub fn count(&self) -> usize {
        self.files.len()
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
        let (name, file_type, _) = self.at(index)?;

        match file_type {
            CoderFileType::DataBase => {
                let project_index = game::project_index(&self.files, name)
                    .ok_or_else(|| Failure::out_of_range("a database needs its .project file"))?;

                // The `.dat` is decoded once: it is also where the `.project`'s key comes from.
                let dat = self.decode_at(index)?;
                let (project_name, _, project_bytes) = self.at(project_index)?;
                let project = Decoded::load(project_bytes, CoderFileType::Project, dat.proj_key_js())
                    .map_err(|failure| failure.in_file(project_name))?;
                Decoded::parse_database(&dat, &project)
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
        let mut dictionary = Dictionary::new();

        for (index, (name, file_type, _)) in self.files.iter().enumerate() {
            if matches!(file_type, CoderFileType::Map | CoderFileType::CommonEvent) {
                let decoded = game::decode_file(&self.files, index).map_err(|err| Failure::from(err).in_file(name))?;
                dictionary.harvest(&decoded)?;
            }
        }
        Ok(dictionary)
    }
}

impl Default for DataFiles {
    fn default() -> Self {
        Self::new()
    }
}
