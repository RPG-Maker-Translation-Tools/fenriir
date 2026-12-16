//! A game on disk: finding its archives and data files, extracting them, and Wolf Pro detection.
//!
//! Only with the `std` feature, like the Rust crate's own `game` module. Paths are UTF-8,
//! NUL-terminated `const char *`, and come back the same way (lossily converted, for a path that
//! is not valid UTF-8).
//!
//! ```c
//! FenriirGame* game = fenriir_game_open("Game", &error);
//! if (game) {
//!     size_t count = 0;
//!     fenriir_game_extract_all(game, "out", NULL, NULL, 0, &count, &error);
//!     fenriir_game_free(game);
//! }
//! ```

use crate::{
    archive::extra_keys,
    buffer::{FenriirBuffer, fail, fail_with, input, lend, succeed},
    data::{Failure, FenriirDecoded, FenriirFileType, database_json, finish, model_json},
    error::FenriirError,
    pro::FenriirProArchiveKey,
    wolfx::FenriirDictionary,
};
use alloc::{boxed::Box, vec::Vec};
use core::{ffi::c_char, ptr};
use fenriir_core::{
    game::{self, DataFiles, Game, GameError},
    rpg::coder::FileType as CoderFileType,
};
use std::{
    ffi::{CStr, CString},
    path::{Path, PathBuf},
};

fn game_code(error: &GameError) -> FenriirError {
    match error {
        GameError::Io { .. } => FenriirError::Io,
        GameError::Archive { source, .. } => FenriirError::from(source),
        GameError::Data { source, .. } => FenriirError::from(source),
        GameError::Pro { source, .. } => FenriirError::from(source),
        GameError::NotAGame(_) => FenriirError::NotAGame,
        GameError::UnsafePath(_) => FenriirError::UnsafePath,
        GameError::Collision(_) => FenriirError::Collision,
    }
}

/// A path argument: NUL-terminated UTF-8, or a reported error.
unsafe fn path_arg(path: *const c_char, error: *mut FenriirError) -> Option<PathBuf> {
    if path.is_null() {
        return fail(error, FenriirError::NullArgument, None);
    }

    // SAFETY: the caller promises `path` is a valid NUL-terminated string.
    match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(path) => Some(PathBuf::from(path)),
        Err(_) => fail(error, FenriirError::InvalidArgument, None),
    }
}

fn c_string(path: &Path) -> CString {
    // A path cannot hold a NUL, so this only falls back for something already broken.
    CString::new(path.to_string_lossy().into_owned()).unwrap_or_default()
}



/// A game folder: where its archives and data live, and whether it is Wolf Pro. Free it with
/// [`fenriir_game_free`].
pub struct FenriirGame {
    game: Game,
    root: CString,
    data_folder: CString,
    archives: Vec<CString>,
    carrier: Option<CString>,
}

/// Open a game folder, finding its data folder and archives. A `Data.wolf` (or any `data.<ext>`)
/// beside the executable wins over a `Data/` directory.
///
/// Returns null on failure, with [`FenriirError::NotAGame`] when there is neither. Free the result
/// with [`fenriir_game_free`].
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_open(path: *const c_char, error: *mut FenriirError) -> *mut FenriirGame {
    let Some(path) = (unsafe { path_arg(path, error) }) else {
        return ptr::null_mut();
    };

    match Game::open(&path) {
        Ok(game) => {
            succeed(error);
            Box::into_raw(Box::new(FenriirGame {
                root: c_string(game.root()),
                data_folder: c_string(game.data_folder()),
                archives: game.archives().iter().map(|archive| c_string(archive)).collect(),
                carrier: game.carrier().map(c_string),
                game,
            }))
        }
        Err(err) => fail_with(error, game_code(&err), &err, ptr::null_mut()),
    }
}

/// Free a game. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_free(game: *mut FenriirGame) {
    if !game.is_null() {
        // SAFETY: the caller promises this came from `fenriir_game_open` and has not been freed.
        drop(unsafe { Box::from_raw(game) });
    }
}

/// The game's root folder, borrowed from the handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_root(game: *const FenriirGame) -> *const c_char {
    // SAFETY: the caller promises a valid pointer or null, which `as_ref` handles.
    unsafe { game.as_ref() }.map_or(ptr::null(), |game| game.root.as_ptr())
}

/// The folder its data lives in - the root itself, or its `Data/` directory - borrowed from the
/// handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_data_folder(game: *const FenriirGame) -> *const c_char {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }.map_or(ptr::null(), |game| game.data_folder.as_ptr())
}

/// How many archives the game ships. Zero for an unpacked game or a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_archive_count(game: *const FenriirGame) -> usize {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }.map_or(0, |game| game.archives.len())
}

/// Archive number `index`'s path, borrowed from the handle. Null for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_archive_path(game: *const FenriirGame, index: usize) -> *const c_char {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }
        .and_then(|game| game.archives.get(index))
        .map_or(ptr::null(), |archive| archive.as_ptr())
}

/// Whether the game's executable is one of the names Wolf uses.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_has_executable(game: *const FenriirGame) -> bool {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }.is_some_and(|game| game.game.has_executable())
}

/// Whether the game is Wolf Pro: a key carrier file sits in its data folder.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_is_pro(game: *const FenriirGame) -> bool {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }.is_some_and(|game| game.game.is_pro())
}

/// The key carrier file's path, borrowed from the handle, or null when the game is not Wolf Pro.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_carrier(game: *const FenriirGame) -> *const c_char {
    // SAFETY: as `fenriir_game_root`.
    unsafe { game.as_ref() }
        .and_then(|game| game.carrier.as_ref())
        .map_or(ptr::null(), |carrier| carrier.as_ptr())
}

/// Recover a Wolf Pro game's archive key from its carrier file.
///
/// Returns 1 and fills `out` when a key was recovered, 0 when the game is not Wolf Pro (not an
/// error), and -1 on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_pro_archive_key(
    game: *const FenriirGame,
    out: *mut FenriirProArchiveKey,
    error: *mut FenriirError,
) -> i32 {
    // SAFETY: as `fenriir_game_root`.
    let Some(game) = (unsafe { game.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, -1);
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, -1);
    }

    match game.game.pro_archive_key() {
        None => {
            succeed(error);
            0
        }
        Some(Err(err)) => fail_with(error, game_code(&err), &err, -1),
        Some(Ok(key)) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { out.write(FenriirProArchiveKey::from(&key)) };
            succeed(error);
            1
        }
    }
}

/// Extract every archive into `out_dir`, creating it.
///
/// A `data.<ext>` archive goes straight into it, any other into the subdirectory it is named for. A name that is not UTF-8 has each byte of
/// its non-ASCII characters written as `%XX`. The extra keys are tried before the built-in ones, as
/// for [`fenriir_archive_open`](crate::archive::fenriir_archive_open). Writes how many files were
/// extracted to `out_count` (which may be null). Entry names that would escape `out_dir` are
/// refused with [`FenriirError::UnsafePath`] - that includes names Windows would write elsewhere, such as
/// `a.` or `CON` - and two entries of one archive that would become one file with
/// [`FenriirError::Collision`]. A later archive replaces a file an earlier one wrote.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_game_extract_all(
    game: *const FenriirGame,
    out_dir: *const c_char,
    extra_keys_ptr: *const *const u8,
    extra_key_lens: *const usize,
    extra_key_count: usize,
    out_count: *mut usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: as `fenriir_game_root`.
    let Some(game) = (unsafe { game.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let Some(out_dir) = (unsafe { path_arg(out_dir, error) }) else {
        return false;
    };

    let Some(extra) = (unsafe { extra_keys(extra_keys_ptr, extra_key_lens, extra_key_count, error) }) else {
        return false;
    };

    match game.game.extract_all(&out_dir, &extra) {
        Ok(count) => {
            if !out_count.is_null() {
                // SAFETY: checked non-null; the caller promises it is writable.
                unsafe { *out_count = count };
            }
            succeed(error);
            true
        }
        Err(err) => fail_with(error, game_code(&err), &err, false),
    }
}

/// Read one archive file from disk and work out its key, trying the extra keys before the
/// built-in ones (see [`fenriir_archive_open`](crate::archive::fenriir_archive_open)). The key is
/// written to `out_key` (which may be null).
///
/// Free both buffers with [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free). Returns the
/// archive's bytes as they are on disk, still encrypted, or an empty buffer on failure, which
/// leaves `out_key` empty too.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_read_archive(
    path: *const c_char,
    extra_keys_ptr: *const *const u8,
    extra_key_lens: *const usize,
    extra_key_count: usize,
    out_key: *mut FenriirBuffer,
    error: *mut FenriirError,
) -> FenriirBuffer {
    if !out_key.is_null() {
        // SAFETY: checked non-null; the caller promises it is writable.
        unsafe { out_key.write(FenriirBuffer::empty()) };
    }
    let Some(path) = (unsafe { path_arg(path, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(extra) = (unsafe { extra_keys(extra_keys_ptr, extra_key_lens, extra_key_count, error) }) else {
        return FenriirBuffer::empty();
    };

    match Game::read_archive(&path, &extra) {
        Ok((bytes, key)) => {
            if !out_key.is_null() {
                // SAFETY: checked non-null; the caller promises it is writable.
                unsafe { out_key.write(FenriirBuffer::from_vec(key.as_bytes().to_vec())) };
            }
            succeed(error);
            FenriirBuffer::from_vec(bytes)
        }
        Err(err) => fail_with(error, game_code(&err), &err, FenriirBuffer::empty()),
    }
}



/// Every data file in a game - maps, databases, common events, `Game.dat` - read out of its
/// archives, or straight off disk for an unpacked game.
pub struct FenriirDataFiles {
    files: DataFiles,
}

/// Read every data file out of a game. The extra keys are tried alongside the built-in ones, as
/// for [`fenriir_archive_open`](crate::archive::fenriir_archive_open).
///
/// Returns null on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_load(
    game: *const FenriirGame,
    extra_keys_ptr: *const *const u8,
    extra_key_lens: *const usize,
    extra_key_count: usize,
    error: *mut FenriirError,
) -> *mut FenriirDataFiles {
    // SAFETY: as `fenriir_game_root`.
    let Some(game) = (unsafe { game.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    };
    let Some(extra) = (unsafe { extra_keys(extra_keys_ptr, extra_key_lens, extra_key_count, error) }) else {
        return ptr::null_mut();
    };

    match DataFiles::load(&game.game, &extra) {
        Ok(files) => {
            succeed(error);
            Box::into_raw(Box::new(FenriirDataFiles { files }))
        }
        Err(err) => fail_with(error, game_code(&err), &err, ptr::null_mut()),
    }
}

/// Free a set of data files. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_free(files: *mut FenriirDataFiles) {
    if !files.is_null() {
        // SAFETY: the caller promises this came from `fenriir_datafiles_load` and has not been
        // freed.
        drop(unsafe { Box::from_raw(files) });
    }
}

/// How many data files were found. Zero for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_count(files: *const FenriirDataFiles) -> usize {
    // SAFETY: as `fenriir_game_root`.
    unsafe { files.as_ref() }.map_or(0, |files| files.files.raw().len())
}

/// File number `index`'s path within the game, as UTF-8 (not NUL-terminated), borrowed from the
/// handle. Null for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_name(
    files: *const FenriirDataFiles,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    // SAFETY: as `fenriir_game_root`.
    unsafe { files.as_ref() }
        .and_then(|files| files.files.raw().get(index))
        .map_or(ptr::null(), |(name, _, _)| lend(name.as_bytes(), out_len))
}

/// What kind of data file number `index` is, or -1 for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_file_type(files: *const FenriirDataFiles, index: usize) -> i32 {
    // SAFETY: as `fenriir_game_root`.
    unsafe { files.as_ref() }
        .and_then(|files| files.files.raw().get(index))
        .map_or(-1, |(_, file_type, _)| FenriirFileType::from(*file_type) as i32)
}

/// File number `index`'s bytes exactly as they were stored, still encrypted, borrowed from the
/// handle. Null for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_raw(
    files: *const FenriirDataFiles,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    // SAFETY: as `fenriir_game_root`.
    unsafe { files.as_ref() }
        .and_then(|files| files.files.raw().get(index))
        .map_or(ptr::null(), |(_, _, bytes)| lend(bytes, out_len))
}

/// Decode file number `index`. A `.project` is decoded with the key its paired `.dat` carries, as
/// the Rust crate's `decode_all` does.
///
/// Returns null on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_decode(
    files: *const FenriirDataFiles,
    index: usize,
    error: *mut FenriirError,
) -> *mut FenriirDecoded {
    let Some(files) = (unsafe { files.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    };
    if index >= files.files.raw().len() {
        return fail(error, FenriirError::OutOfRange, ptr::null_mut());
    }

    match game::decode_file(files.files.raw(), index) {
        Ok(decoded) => {
            succeed(error);
            FenriirDecoded::from_coder(decoded.into_owned()).boxed()
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

/// Parse file number `index` into JSON: a map, the common events, `Game.dat`, or a database (whose
/// `.project` is found and decoded for you). A `.project` on its own and a tileset are rejected
/// with [`FenriirError::OutOfRange`].
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_to_json(
    files: *const FenriirDataFiles,
    index: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_game_root`.
    let Some(files) = (unsafe { files.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    let Some((name, file_type, bytes)) = files.files.raw().get(index) else {
        return fail(error, FenriirError::OutOfRange, FenriirBuffer::empty());
    };

    let wolf =
        |err: fenriir_core::error::WolfError| Failure::new(FenriirError::from(&err), alloc::format!("{name}: {err}"));
    let result = match file_type {
        CoderFileType::DataBase => fenriir_core::rpg::coder::Decoded::load(bytes, *file_type, None)
            .map_err(wolf)
            .and_then(|dat| {
                let project = game::project_index(files.files.raw(), name)
                    .map(|at| &files.files.raw()[at])
                    .ok_or_else(|| Failure::out_of_range("a database needs its .project file"))?;
                let project =
                    fenriir_core::rpg::coder::Decoded::load(&project.2, CoderFileType::Project, dat.proj_key())
                        .map_err(wolf)?;
                database_json(&dat, &project)
            }),
        CoderFileType::Project | CoderFileType::TileSetData => Err(Failure::out_of_range(
            "a .project is read with its .dat, and a tileset has no parser",
        )),
        _ => fenriir_core::rpg::coder::Decoded::load(bytes, *file_type, None)
            .map_err(wolf)
            .and_then(|decoded| model_json(&decoded)),
    };
    finish(error, result)
}

/// Build a `.wolfx` dictionary out of every map and common event in the data files.
///
/// Returns null on failure. Free the result with
/// [`fenriir_dictionary_free`](crate::wolfx::fenriir_dictionary_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_datafiles_wolfx_dictionary(
    files: *const FenriirDataFiles,
    error: *mut FenriirError,
) -> *mut FenriirDictionary {
    // SAFETY: as `fenriir_game_root`.
    let Some(files) = (unsafe { files.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    };

    let result = files
        .files
        .decode_all()
        .and_then(|decoded| game::wolfx_dictionary(&decoded));
    match result {
        Ok(dictionary) => {
            succeed(error);
            FenriirDictionary::from_inner(dictionary)
        }
        Err(err) => fail_with(error, game_code(&err), &err, ptr::null_mut()),
    }
}



/// Which kind of data file an archive entry's name makes it, by Wolf's own rules, or -1 when it is
/// not one. `name` is the entry path, `/`- or `\`-separated.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_classify(name: *const u8, len: usize) -> i32 {
    if name.is_null() {
        return -1;
    }
    // SAFETY: the caller promises `name` is valid for `len` bytes.
    let raw = unsafe { core::slice::from_raw_parts(name, len) };
    let decoded;
    let path = if let Ok(utf8) = core::str::from_utf8(raw) {
        utf8
    } else {
        decoded = game::entry_name(raw, 932);
        &decoded
    };
    game::classify(path).map_or(-1, |file_type| FenriirFileType::from(file_type) as i32)
}

/// The `.project` path that pairs with a database `.dat` path. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_project_name(name: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(name) = (unsafe { input(name, len, error) }) else {
        return FenriirBuffer::empty();
    };

    succeed(error);
    let out = if name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".dat") {
        let mut out = Vec::with_capacity(name.len() + 4);
        out.extend_from_slice(&name[..name.len() - 4]);
        out.extend_from_slice(b".project");
        out
    } else {
        name.to_vec()
    };
    FenriirBuffer::from_vec(out)
}

/// Whether a path names one of the files Wolf Pro hides its archive key in. Those are the files an
/// extractor must not try to unpack.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_is_carrier(path: *const c_char) -> bool {
    // SAFETY: the caller promises `path` is a valid NUL-terminated string when non-null.
    if path.is_null() {
        return false;
    }
    unsafe { CStr::from_ptr(path) }
        .to_str()
        .is_ok_and(|path| game::is_carrier(Path::new(path)))
}
