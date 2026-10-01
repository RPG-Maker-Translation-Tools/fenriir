//! Working with a Wolf game on disk.
//!
//! Everything else in this crate takes byte slices and returns values; this module is the one
//! place that knows about the filesystem. It is deliberately thin and self-contained, so it can
//! be lifted into a command-line tool without dragging the rest of the crate along.
//!
//! What it does not do is as important as what it does. UberWolf's equivalent changes the process
//! working directory while extracting, keeps its decode state in globals, and shells out to
//! itself to survive a wrong key. None of that happens here: output paths are passed explicitly,
//! state belongs to values, and a wrong key is an ordinary `Err`.
//!
//! ```no_run
//! use fenriir::game::Game;
//!
//! let game = Game::open(r"C:\games\some-wolf-game")?;
//! for archive in game.archives() {
//!     println!("{}", archive.display());
//! }
//! game.extract_all(r"C:\out", &[])?;
//! # Ok::<(), fenriir::game::GameError>(())
//! ```

use crate::{
    dxa::{
        Archive, detect,
        header::{char_len, split_path},
    },
    error::{DxaError, WolfError},
    pro,
    rpg::{
        coder::{Decoded, FileType},
        common_events::CommonEvents,
        database::Database,
        game_dat::GameDat,
        map::Map,
    },
};
use alloc::{
    borrow::{Cow, ToOwned},
    string::String,
    vec::Vec,
};
use core::fmt::Write;
use std::{
    collections::{HashMap, HashSet},
    ffi::OsStr,
    fs, io,
    path::{Path, PathBuf},
};

/// The executables a Wolf game ships, matched ignoring ASCII case.
pub const GAME_EXE_NAMES: [&str; 2] = ["Game.exe", "GamePro.exe"];

/// The directory a game's archives usually live in.
pub const DATA_FOLDER: &str = "Data";

/// The directory holding a game's databases and common events, once extracted.
pub const BASIC_DATA_FOLDER: &str = "BasicData";

/// UTF-8's code page, which has no two-byte characters to hide a separator in.
const UTF8_CODE_PAGE: u32 = 65001;

/// Something went wrong working with a game on disk.
#[derive(Debug)]
pub enum GameError {
    /// A filesystem operation failed.
    Io {
        /// What was being read or written.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// An archive could not be read.
    Archive {
        /// Which archive.
        path: PathBuf,
        /// The underlying error.
        source: DxaError,
    },
    /// A data file could not be decoded or parsed.
    Data {
        /// Which file, as it is named inside the archive.
        path: String,
        /// The underlying error.
        source: WolfError,
    },
    /// A Wolf Pro key could not be recovered.
    Pro {
        /// Which file.
        path: PathBuf,
        /// The underlying error.
        source: crate::error::ProError,
    },
    /// Nothing that looks like a Wolf game is at this path.
    NotAGame(PathBuf),
    /// An archive entry's name would escape the output directory.
    UnsafePath(String),
    /// Two archive entries would be extracted to the same file.
    Collision(String),
}

impl core::fmt::Display for GameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Archive { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Data { path, source } => write!(f, "{path}: {source}"),
            Self::Pro { path, source } => write!(f, "{}: {source}", path.display()),
            Self::NotAGame(path) => write!(
                f,
                "no Wolf game at {}: found neither a data archive nor a {DATA_FOLDER} directory",
                path.display()
            ),
            Self::UnsafePath(path) => write!(f, "archive entry {path:?} escapes the output directory"),
            Self::Collision(path) => write!(f, "archive entry {path:?} would overwrite another entry's file"),
        }
    }
}

impl core::error::Error for GameError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Archive { source, .. } => Some(source),
            Self::Data { source, .. } => Some(source),
            Self::Pro { source, .. } => Some(source),
            Self::NotAGame(_) | Self::UnsafePath(_) | Self::Collision(_) => None,
        }
    }
}

/// The child of `dir` called `name` that satisfies `wanted`, matched ignoring ASCII case.
///
/// Windows does not tell `Data` from `data`, and a game repacked by a lowercasing tool, or read off
/// a case-sensitive filesystem, should open the same. The exact spelling is tried first, so the
/// directory is only listed when it is not there.
fn find_child(dir: &Path, name: &str, wanted: fn(&Path) -> bool) -> Option<PathBuf> {
    let exact = dir.join(name);
    if wanted(&exact) {
        return Some(exact);
    }

    fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().eq_ignore_ascii_case(name))
        .map(|entry| entry.path())
        .find(|path| wanted(path))
}

/// Read a file, tagging any failure with its path.
fn read(path: &Path) -> Result<Vec<u8>, GameError> {
    fs::read(path).map_err(|source| GameError::Io {
        path: path.to_owned(),
        source,
    })
}

/// A Wolf game directory.
pub struct Game {
    root: PathBuf,
    data_folder: PathBuf,
    archives: Vec<PathBuf>,
}

impl Game {
    /// Find the game at `root` and locate its archives.
    ///
    /// A `data.<ext>` file sitting in the game folder wins over a `Data/` directory, and the
    /// order matters: extracting creates a `Data/` directory whose contents would otherwise be
    /// mistaken for the archives on a second run. Only that file and any Pro key carriers beside it
    /// are listed then. Any other archive in the game folder counts only when there is no `Data/`.
    ///
    /// # Errors
    ///
    /// [`GameError::NotAGame`] when neither layout is present, and [`GameError::Io`] when the
    /// directory cannot be listed.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, GameError> {
        let root = root.as_ref().to_owned();

        let mut archives = Self::list_archives(&root)?;
        let is_data = |path: &PathBuf| archive_folder(path).is_none();

        let data_folder = if archives.iter().any(is_data) {
            // A single data archive in the game folder takes precedence, and whatever else there
            // happens to share an archive extension is no part of the game.
            archives.retain(|path| is_data(path) || is_carrier(path));
            root.clone()
        } else if let Some(nested) = find_child(&root, DATA_FOLDER, Path::is_dir) {
            archives = Self::list_archives(&nested)?;
            nested
        } else if archives.is_empty() {
            return Err(GameError::NotAGame(root));
        } else {
            root.clone()
        };
        archives.sort();

        Ok(Self {
            root,
            data_folder,
            archives,
        })
    }

    /// The game's root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The directory the archives were found in.
    #[must_use]
    pub fn data_folder(&self) -> &Path {
        &self.data_folder
    }

    /// The archives found, sorted by path.
    #[must_use]
    pub fn archives(&self) -> &[PathBuf] {
        &self.archives
    }

    /// Whether the game's executable is one of the names Wolf uses.
    #[must_use]
    pub fn has_executable(&self) -> bool {
        GAME_EXE_NAMES
            .iter()
            .any(|name| find_child(&self.root, name, Path::is_file).is_some())
    }

    /// Every file in `dir` whose extension is one Wolf packs archives under.
    ///
    /// Not recursive: Wolf keeps its archives in one flat directory.
    fn list_archives(dir: &Path) -> Result<Vec<PathBuf>, GameError> {
        if !dir.is_dir() {
            return Ok(Vec::new());
        }

        let entries = fs::read_dir(dir).map_err(|source| GameError::Io {
            path: dir.to_owned(),
            source,
        })?;

        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| GameError::Io {
                path: dir.to_owned(),
                source,
            })?;
            let path = entry.path();

            let is_archive = path.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| {
                detect::ARCHIVE_EXTENSIONS
                    .iter()
                    .any(|known| ext.eq_ignore_ascii_case(known))
            });

            if is_archive && path.is_file() {
                out.push(path);
            }
        }

        Ok(out)
    }

    /// Read one archive into memory and work out its key.
    ///
    /// `extra_keys` are tried before the built-in ones, for a game whose key is known but not
    /// shipped with this crate.
    ///
    /// # Errors
    ///
    /// [`GameError::Io`] if the file cannot be read, and [`GameError::Archive`] if it cannot be
    /// opened - which includes "no key we know of works".
    pub fn read_archive(path: &Path, extra_keys: &[&[u8]]) -> Result<(Vec<u8>, ArchiveKey), GameError> {
        let bytes = read(path)?;
        let failed = |source| GameError::Archive {
            path: path.to_owned(),
            source,
        };
        let key = detect::detect(&bytes, extra_keys)
            .map_err(failed)?
            .key()
            .ok_or_else(|| {
                failed(DxaError::Undecryptable {
                    what: "Wolf Pro archive: derive its key with crypt::dxarckey first",
                })
            })?
            .to_vec();
        Ok((bytes, ArchiveKey(key)))
    }

    /// The archives that hold game data: every archive but the Pro key carrier, which holds a
    /// key and is not itself an archive.
    pub fn data_archives(&self) -> impl Iterator<Item = &Path> {
        self.archives
            .iter()
            .map(PathBuf::as_path)
            .filter(|path| !is_carrier(path))
    }

    /// Open one of this game's archives over its bytes, recovering the key from the carrier when
    /// the archive is Wolf Pro and none of `extra_keys` opens it.
    ///
    /// `pro_key` caches that key across calls, so a game split into several archives recovers it
    /// once - and a game that never needs it never reads the carrier.
    fn open_data_archive(
        &self,
        path: &Path,
        bytes: Vec<u8>,
        extra_keys: &[&[u8]],
        pro_key: &mut Option<Vec<u8>>,
    ) -> Result<Archive<'static>, GameError> {
        let failed = |source| GameError::Archive {
            path: path.to_owned(),
            source,
        };

        let (detected, archive) = detect::trial(&bytes, extra_keys).map_err(failed)?;
        if let Some(archive) = archive {
            return Ok(archive.detach().attach(bytes));
        }

        let key = match detected.key() {
            Some(key) => key,
            None => {
                if pro_key.is_none() {
                    let key = self.pro_archive_key().ok_or_else(|| {
                        failed(DxaError::Undecryptable {
                            what: "Wolf Pro archive, but no key carrier in the data folder",
                        })
                    })??;
                    *pro_key = Some(key.key_buffer());
                }
                pro_key.as_deref().unwrap_or_default()
            }
        };
        Archive::open_owned(bytes, key).map_err(failed)
    }

    /// Extract every archive into `out_dir`, preserving the paths inside them.
    ///
    /// A `data.<ext>` archive holds the whole data folder and is extracted straight into
    /// `out_dir`. Any other archive holds one folder's contents, and goes into the subdirectory it
    /// is named for. `extra_keys` are as for [`Game::read_archive`].
    ///
    /// Filenames are raw bytes in the archive's code page. A name that is valid UTF-8 is written as
    /// it stands, and any other is decoded from that code page (Shift-JIS when the archive declares
    /// none), so that the game finds the extracted file under the name it asks for. In a name that
    /// does not decode, each byte of a non-ASCII character and each `%` is written as `%XX`: two
    /// different names must not become the same file.
    ///
    /// # Errors
    ///
    /// [`GameError::Io`], [`GameError::Archive`], [`GameError::UnsafePath`] for an entry whose
    /// name would write outside `out_dir`, and [`GameError::Collision`] for one whose file another
    /// entry of the same archive has already been written to - names that differ only in case count
    /// as one file. A file an earlier archive wrote is replaced by a later one's, as
    /// [`DataFiles::load`] lets the later archive win.
    pub fn extract_all(&self, out_dir: impl AsRef<Path>, extra_keys: &[&[u8]]) -> Result<usize, GameError> {
        let out_dir = out_dir.as_ref();
        // Keyed by the lowercased path: Windows and macOS would write `A.png` and `a.png` to one
        // file, and the game treats those names as one too.
        let mut written = HashSet::new();
        let mut pro_key = None;

        for archive_path in self.data_archives() {
            let archive = self.open_data_archive(archive_path, read(archive_path)?, extra_keys, &mut pro_key)?;

            let folder = match archive_folder(archive_path) {
                Some(stem) => safe_join(out_dir, stem.as_encoded_bytes(), UTF8_CODE_PAGE)?,
                None => out_dir.to_owned(),
            };

            // Within one archive a repeat is a clash; across archives it is an override.
            let mut seen = HashSet::new();
            for entry in archive.entries() {
                let target = safe_join(&folder, &entry.path, archive.char_code_format())?;
                if !seen.insert(target.to_string_lossy().to_lowercase()) {
                    return Err(GameError::Collision(String::from_utf8_lossy(&entry.path).into_owned()));
                }

                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|source| GameError::Io {
                        path: parent.to_owned(),
                        source,
                    })?;
                }

                let data = archive.read(entry).map_err(|source| GameError::Archive {
                    path: archive_path.to_owned(),
                    source,
                })?;

                fs::write(&target, data).map_err(|source| GameError::Io { path: target, source })?;
            }
            written.extend(seen);
        }

        Ok(written.len())
    }
}

/// The folder an archive's entries belong in: the one it is named for, or `None` for a
/// `data.<ext>` archive, which holds the whole data folder.
#[must_use]
pub fn archive_folder(path: &Path) -> Option<&OsStr> {
    path.file_stem().filter(|stem| !stem.eq_ignore_ascii_case(DATA_FOLDER))
}

/// The key an archive turned out to need.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveKey(Vec<u8>);

impl ArchiveKey {
    /// The key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Join `name` onto `base`, refusing anything that would escape it.
///
/// Archive filenames come from an untrusted file, so `..`, drive letters and the names Windows would
/// write somewhere else have to be rejected rather than normalised away.
fn safe_join(base: &Path, name: &[u8], code_page: u32) -> Result<PathBuf, GameError> {
    let refuse = || GameError::UnsafePath(String::from_utf8_lossy(name).into_owned());
    let mut out = base.to_owned();

    for part in split_path(name, code_page) {
        if part == b"." {
            continue;
        }
        if part == b".." || part.contains(&b':') || is_windows_alias(part) {
            return Err(refuse());
        }
        out.push(file_name(part, code_page).as_ref());
    }

    if out == base {
        return Err(refuse());
    }

    Ok(out)
}

/// Whether Windows would write `part` to another file than its own name says: it drops trailing
/// dots and spaces, so `x.` and `x` are one file, and a device name (`CON`, `NUL`, `COM1`, ...)
/// is the device whatever extension follows it, so the data would vanish.
fn is_windows_alias(part: &[u8]) -> bool {
    const DEVICES: [&[u8]; 4] = [b"CON", b"PRN", b"AUX", b"NUL"];

    if matches!(part.last(), Some(b'.' | b' ')) {
        return true;
    }

    let stem = part
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or_default()
        .trim_ascii_end();
    let numbered =
        |prefix: &[u8; 3]| matches!(stem, [a, b, c, b'1'..=b'9'] if [*a, *b, *c].eq_ignore_ascii_case(prefix));

    DEVICES.iter().any(|device| stem.eq_ignore_ascii_case(device)) || numbered(b"COM") || numbered(b"LPT")
}

/// The file name one path component is written under, as [`Game::extract_all`] describes.
fn file_name(part: &[u8], code_page: u32) -> Cow<'_, str> {
    if let Ok(name) = core::str::from_utf8(part) {
        return Cow::Borrowed(name);
    }

    // No byte of a multi-byte character decodes to ASCII, so this adds no separator or `..` to what
    // `safe_join` has checked.
    let encoding = match code_page {
        936 => encoding_rs::GBK,
        949 => encoding_rs::EUC_KR,
        950 => encoding_rs::BIG5,
        _ => encoding_rs::SHIFT_JIS,
    };
    if let Some(name) = encoding.decode_without_bom_handling_and_without_replacement(part) {
        return name;
    }

    let mut out = String::with_capacity(part.len() * 3);
    let mut rest = part;
    while let Some(&byte) = rest.first() {
        let len = char_len(rest, code_page);
        if len == 1 && matches!(byte, 0x20..=0x7E) && byte != b'%' {
            out.push(char::from(byte));
        } else {
            for byte in &rest[..len] {
                // Writing to a `String` cannot fail.
                let _ = write!(out, "%{byte:02X}");
            }
        }
        rest = &rest[len..];
    }
    Cow::Owned(out)
}

/// An archive entry's path as text, `/`-separated.
///
/// Each component is named as [`Game::extract_all`] describes, so two different entries do not
/// share a name the way they would after a lossy conversion.
#[must_use]
pub fn entry_name(path: &[u8], code_page: u32) -> String {
    let mut out = String::with_capacity(path.len());
    for (i, part) in split_path(path, code_page).into_iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&file_name(part, code_page));
    }
    out
}

/// Which kind of Wolf data file a name refers to, or `None` when it is not one.
///
/// `SysDataBaseBasic.dat` is deliberately excluded: it is not a database despite its name and its
/// paired `.project`, and Wolf's own tooling skips it too.
// These match on the whole name, not just the extension: several kinds are told apart by their
// full filename, and the name has already been lowercased.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
#[must_use]
pub fn classify(name: &str) -> Option<FileType> {
    let lower = name.to_ascii_lowercase();
    // An archive entry may use either separator.
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);

    if base.ends_with(".mps") {
        Some(FileType::Map)
    } else if base == "game.dat" {
        Some(FileType::GameDat)
    } else if base == "commonevent.dat" {
        Some(FileType::CommonEvent)
    } else if base == "tilesetdata.dat" {
        Some(FileType::TileSetData)
    } else if base.ends_with("database.dat") {
        Some(FileType::DataBase)
    } else if base.ends_with(".project") {
        Some(FileType::Project)
    } else {
        None
    }
}

/// Recursively collect every classifiable file under `dir` into `out`, named by its path relative
/// to the walk's root with `/` separators - matching how an archive names its own entries.
///
/// Wolf keeps a game's loose data nested in named subfolders (`MapData/`, `BasicData/`, ...),
/// unlike [`Game::list_archives`], which only ever looks in one flat directory.
fn walk_data_files(dir: &Path, prefix: &str, out: &mut Vec<(String, FileType, Vec<u8>)>) -> Result<(), GameError> {
    let entries = fs::read_dir(dir).map_err(|source| GameError::Io {
        path: dir.to_owned(),
        source,
    })?;

    for entry in entries {
        let entry = entry.map_err(|source| GameError::Io {
            path: dir.to_owned(),
            source,
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel_name = if prefix.is_empty() {
            name
        } else {
            alloc::format!("{prefix}/{name}")
        };

        // `file_type` does not follow symlinks, so a link back up the tree is not walked into.
        let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
        if is_dir {
            walk_data_files(&path, &rel_name, out)?;
        } else if let Some(file_type) = classify(&rel_name).filter(|_| path.is_file()) {
            out.push((rel_name, file_type, read(&path)?));
        }
    }

    Ok(())
}

/// Which of `files` is the `.project` that pairs with the database named `dat_name`.
#[must_use]
pub fn project_index(files: &[(String, FileType, Vec<u8>)], dat_name: &str) -> Option<usize> {
    let wanted = project_name(dat_name);
    files
        .iter()
        .position(|(name, file_type, _)| *file_type == FileType::Project && name.eq_ignore_ascii_case(&wanted))
}

/// The key the `.project` named `project` needs, read out of its paired `.dat`.
///
/// `None` when there is no such `.dat`, when it does not decode, or when it carries no key.
#[must_use]
pub fn project_key_for(files: &[(String, FileType, Vec<u8>)], project: &str) -> Option<u16> {
    let (_, _, dat) = files.iter().find(|(name, file_type, _)| {
        *file_type == FileType::DataBase && project_name(name).eq_ignore_ascii_case(project)
    })?;
    Decoded::load(dat, FileType::DataBase, None).ok()?.proj_key()
}

/// Decode one file out of `files`, pairing a `.project` with its `.dat` and falling back to
/// [`Decoded::load_legacy`] for a `TileSetData.dat` in a non-Pro game.
///
/// # Errors
///
/// Whatever [`Decoded::load`] reports.
pub fn decode_file(files: &[(String, FileType, Vec<u8>)], index: usize) -> Result<Decoded<'_>, WolfError> {
    let (name, file_type, bytes) = &files[index];
    let proj_key = if *file_type == FileType::Project {
        project_key_for(files, name)
    } else {
        None
    };

    let decoded = Decoded::load(bytes, *file_type, proj_key);
    if *file_type == FileType::TileSetData && decoded.as_ref().map_or(true, Decoded::is_pro) {
        let (mut has_siblings, mut pro_game) = (false, false);
        for (_, kind, raw) in files {
            if !matches!(kind, FileType::Project | FileType::TileSetData)
                && let Ok(sibling) = Decoded::load(raw, *kind, None)
            {
                has_siblings = true;
                pro_game |= sibling.is_pro();
                if pro_game {
                    break;
                }
            }
        }
        if has_siblings && !pro_game {
            return Decoded::load_legacy(bytes, *file_type);
        }
    }
    decoded
}

/// Every data file of a game, decoded and ready to parse.
///
/// Holding the decoded buffers is what lets the parsed values borrow rather than copy, and it is
/// also what makes a database readable: its `.project` half needs a key from its `.dat`, so both
/// have to be in hand at once.
pub struct DataFiles {
    files: Vec<(String, FileType, Vec<u8>)>,
}

impl DataFiles {
    /// Read every data file out of a game's archives - or, if it ships none, straight off disk.
    ///
    /// A game distributed unpacked (a developer's own project folder, rather than a build DxLib
    /// archived) has no `.wolf` to read: its `MapData`, `BasicData` and the rest sit as loose
    /// files under [`Game::data_folder`] instead. [`Decoded::load`] detects a file's own
    /// encryption from its content, not from how it arrived, so those loose files decode exactly
    /// as an archive entry with the same name would - the fallback below just walks the directory
    /// tree collecting them instead of an archive's flat entry list.
    ///
    /// # Errors
    ///
    /// [`GameError::Io`] or [`GameError::Archive`].
    pub fn load(game: &Game, extra_keys: &[&[u8]]) -> Result<Self, GameError> {
        let mut files = Vec::new();

        if game.data_archives().next().is_none() {
            walk_data_files(game.data_folder(), "", &mut files)?;
        } else {
            let mut pro_key = None;
            for archive_path in game.data_archives() {
                let archive = game.open_data_archive(archive_path, read(archive_path)?, extra_keys, &mut pro_key)?;
                // Named as the loose layout names them: under the folder the archive stands for.
                let folder = archive_folder(archive_path).map(OsStr::to_string_lossy);

                let mut found = Vec::new();
                for entry in archive.entries() {
                    let name = entry_name(&entry.path, archive.char_code_format());
                    let Some(file_type) = classify(&name) else { continue };
                    let name = match &folder {
                        Some(folder) => alloc::format!("{folder}/{name}"),
                        None => name,
                    };

                    let data = archive.read(entry).map_err(|source| GameError::Archive {
                        path: archive_path.to_owned(),
                        source,
                    })?;
                    found.push((name, file_type, data));
                }

                // A later archive's file replaces an earlier one of the same name, as in the wasm
                // `DataFiles::addArchive`, so a name never appears twice.
                let names: HashSet<String> = found.iter().map(|(name, ..)| name.to_ascii_lowercase()).collect();
                files.retain(|(name, ..)| !names.contains(&name.to_ascii_lowercase()));
                files.append(&mut found);
            }

            // Per-folder encryption leaves the unselected folders loose beside the archives. Archive
            // entries win a name clash. A game whose archive sits in the root has no loose layout
            // to find here, and walking the root would double-count an extracted `Data/`.
            if game.data_folder() != game.root() {
                let archived = files.len();
                let mut loose = Vec::new();
                walk_data_files(game.data_folder(), "", &mut loose)?;
                loose.retain(|(name, ..)| {
                    !files[..archived]
                        .iter()
                        .any(|(have, ..)| have.eq_ignore_ascii_case(name))
                });
                files.append(&mut loose);
            }
        }

        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Self { files })
    }

    /// The raw contents of every data file found, as `(name, kind, bytes)`.
    #[must_use]
    pub fn raw(&self) -> &[(String, FileType, Vec<u8>)] {
        &self.files
    }

    /// Decode every data file.
    ///
    /// Databases are handled in pairs: a Pro `.project` is obfuscated with a key that only its
    /// `.dat` reveals.
    ///
    /// The decoded buffers are returned rather than parsed values, because a parsed value borrows
    /// from its buffer and cannot outlive it. Pass them to [`parse_map`] and friends.
    ///
    /// # Errors
    ///
    /// [`GameError::Data`] for the first file that does not decode.
    pub fn decode_all(&self) -> Result<Vec<DecodedFile<'_>>, GameError> {
        // Everything but a `.project` first, so each `.dat` is decoded once and its key is at hand.
        // A `.dat` that does not decode yields no key, and is reported at its own turn below.
        let mut results: Vec<Option<Result<Decoded<'_>, WolfError>>> = Vec::with_capacity(self.files.len());
        let mut keys: HashMap<String, u16> = HashMap::new();
        for (name, file_type, bytes) in &self.files {
            if *file_type == FileType::Project {
                results.push(None);
                continue;
            }

            let decoded = Decoded::load(bytes, *file_type, None);
            if let (FileType::DataBase, Ok(decoded)) = (file_type, &decoded)
                && let Some(key) = decoded.proj_key()
            {
                keys.insert(project_name(name).to_ascii_lowercase(), key);
            }
            results.push(Some(decoded));
        }

        // A tileset has no parser to tell a 2.x crypt header that happens to carry the Pro marker
        // from a real Pro one, so it follows the rest of the game: one generation per game.
        let (mut has_siblings, mut pro_game) = (false, false);
        for ((_, file_type, _), result) in self.files.iter().zip(&results) {
            if let (false, Some(Ok(decoded))) = (matches!(file_type, FileType::Project | FileType::TileSetData), result)
            {
                has_siblings = true;
                pro_game |= decoded.is_pro();
            }
        }

        let mut out = Vec::with_capacity(self.files.len());
        for ((name, file_type, bytes), result) in self.files.iter().zip(results) {
            let mut decoded = result.unwrap_or_else(|| {
                let key = keys.get(&name.to_ascii_lowercase()).copied();
                Decoded::load(bytes, *file_type, key)
            });
            if *file_type == FileType::TileSetData
                && has_siblings
                && !pro_game
                && decoded.as_ref().map_or(true, Decoded::is_pro)
            {
                decoded = Decoded::load_legacy(bytes, *file_type);
            }

            out.push(DecodedFile {
                name: name.as_str(),
                file_type: *file_type,
                decoded: decoded.map_err(|source| GameError::Data {
                    path: name.clone(),
                    source,
                })?,
                raw: bytes,
            });
        }

        Ok(out)
    }
}

/// One decoded data file, ready to parse.
pub struct DecodedFile<'a> {
    /// Its path inside the archive.
    pub name: &'a str,
    /// What kind of file it is.
    pub file_type: FileType,
    /// Its decoded bytes.
    pub decoded: Decoded<'a>,
    /// The bytes the archive held, before anything was decrypted or decompressed.
    ///
    /// Re-encoding through [`crate::rpg::encoder::DataFile`] should reproduce these exactly.
    pub raw: &'a [u8],
}

/// The `.project` that pairs with a `.dat`.
#[must_use]
pub fn project_name(dat_name: &str) -> String {
    let mut out = String::from(dat_name);
    if out.to_ascii_lowercase().ends_with(".dat") {
        let keep = out.len() - 4;
        out.truncate(keep);
        out.push_str(".project");
    }
    out
}

impl Game {
    /// The Wolf Pro carrier file, if this is a Pro game.
    ///
    /// Pro hides its archive key in one of a handful of specially named archives in the data
    /// folder; the presence of one is what identifies a Pro game. It is also the one archive an
    /// extractor must not try to unpack.
    #[must_use]
    pub fn carrier(&self) -> Option<&Path> {
        self.archives.iter().find(|path| is_carrier(path)).map(PathBuf::as_path)
    }

    /// Whether this is a Wolf Pro game.
    #[must_use]
    pub fn is_pro(&self) -> bool {
        self.carrier().is_some()
    }

    /// Recover this game's archive key, if it is a Pro game.
    ///
    /// # Errors
    ///
    /// [`GameError::Io`] if the carrier cannot be read, and [`GameError::Pro`] if the recovery
    /// fails.
    #[must_use]
    pub fn pro_archive_key(&self) -> Option<Result<pro::ArchiveKey, GameError>> {
        let carrier = self.carrier()?;
        Some((|| {
            let mut bytes = read(carrier)?;
            pro::dxarc_key(&mut bytes).map_err(|source| GameError::Pro {
                path: carrier.to_owned(),
                source,
            })
        })())
    }
}

/// Whether a path names one of Wolf Pro's key carrier files.
#[must_use]
pub fn is_carrier(path: &Path) -> bool {
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| pro::CARRIER_NAMES.iter().any(|name| stem.eq_ignore_ascii_case(name)))
}

/// Build a `.wolfx` decryption dictionary out of a game's own event scripts.
///
/// Every map page and common event is walked, and every string, integer and `.wolfx` key the game
/// ever assigns is recorded. That dictionary is what [`crack`](crate::wolfx::crack) needs.
///
/// # Errors
///
/// [`GameError::Data`] for the first file that does not parse.
pub fn wolfx_dictionary(decoded: &[DecodedFile<'_>]) -> Result<crate::wolfx::Dictionary, GameError> {
    let mut dictionary = crate::wolfx::Dictionary::new();

    for file in decoded {
        match file.file_type {
            FileType::Map => {
                let map = parse_map(file.name, &file.decoded)?;
                dictionary.harvest(
                    map.events
                        .iter()
                        .flat_map(|event| &event.pages)
                        .flat_map(|page| &page.commands),
                );
            }
            FileType::CommonEvent => {
                let events = parse_common_events(file.name, &file.decoded)?;
                dictionary.harvest(events.events.iter().flat_map(|event| &event.commands));
            }
            _ => {}
        }
    }

    Ok(dictionary)
}

/// Parse a decoded map.
///
/// These are free functions rather than methods because a parsed value borrows from its decoded
/// buffer, which the caller has to keep alive - so the two cannot travel together in one value.
///
/// # Errors
///
/// Whatever [`Map::parse`] reports.
pub fn parse_map<'a>(name: &str, decoded: &'a Decoded<'_>) -> Result<Map<'a>, GameError> {
    Map::parse(&mut decoded.cursor()).map_err(|source| GameError::Data {
        path: name.to_owned(),
        source,
    })
}

/// Parse decoded common events.
///
/// # Errors
///
/// Whatever [`CommonEvents::parse`] reports.
pub fn parse_common_events<'a>(name: &str, decoded: &'a Decoded<'_>) -> Result<CommonEvents<'a>, GameError> {
    CommonEvents::parse(&mut decoded.cursor()).map_err(|source| GameError::Data {
        path: name.to_owned(),
        source,
    })
}

/// Parse a decoded database from its two halves.
///
/// # Errors
///
/// Whatever [`Database::parse`] reports.
pub fn parse_database<'a>(
    name: &str,
    dat: &'a Decoded<'_>,
    project: &'a Decoded<'_>,
) -> Result<Database<'a>, GameError> {
    Database::parse(&mut dat.cursor(), &mut project.cursor(), dat.was_encrypted()).map_err(|source| GameError::Data {
        path: name.to_owned(),
        source,
    })
}

/// Parse a decoded `Game.dat`.
///
/// # Errors
///
/// Whatever [`GameDat::parse`] reports.
pub fn parse_game_dat<'a>(name: &str, decoded: &'a Decoded<'_>) -> Result<GameDat<'a>, GameError> {
    GameDat::parse(&mut decoded.cursor(), decoded.was_encrypted()).map_err(|source| GameError::Data {
        path: name.to_owned(),
        source,
    })
}

#[cfg(test)]
#[path = "game_tests.rs"]
mod tests;
