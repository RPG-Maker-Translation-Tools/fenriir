//! The round trip through the C API over real games, all in memory: archive -> decoded file -> JSON
//! -> bytes -> encoded file -> builder -> archive, and the same bytes come back.
//!
//! Set `FENRIIR_TEST_GAME` as `tests/real_game.rs` of the Rust crate takes it: a game folder, or a
//! folder holding games at any depth, or several of either separated the way `PATH` is. Nothing is
//! compared against stored hashes: each game is its own reference. Without the variable the test
//! is skipped.
#![cfg(feature = "std")]

mod common;

use common::*;
// `fixture_check.rs` below is a core example that says `fenriir`, which here is also the name of the C library.
extern crate fenriir as fenriir_capi;
extern crate fenriir_core as fenriir;

use fenriir::game::Game;
use fenriir_capi::*;
use std::{collections::HashMap, ffi::CString, path::Path, ptr};

#[path = "../../examples/fixture_check.rs"]
#[allow(dead_code)]
mod fixture_check;

const GAME_DAT: i32 = FenriirFileType::GameDat as i32;
const DATABASE: i32 = FenriirFileType::Database as i32;
const PROJECT: i32 = FenriirFileType::Project as i32;
const TILESET: i32 = FenriirFileType::TilesetData as i32;
const MAP: i32 = FenriirFileType::Map as i32;
const COMMON_EVENT: i32 = FenriirFileType::CommonEvent as i32;

/// The JSON `flags` a decoded file asks for.
unsafe fn flags_of(decoded: *const FenriirDecoded) -> u32 {
    unsafe {
        if fenriir_decoded_was_encrypted(decoded) {
            FENRIIR_DUMP_WAS_ENCRYPTED
        } else {
            0
        }
    }
}

unsafe fn payload_of<'a>(decoded: *const FenriirDecoded) -> &'a [u8] {
    unsafe {
        let mut len = 0;
        let data = fenriir_decoded_payload(decoded, &raw mut len);
        std::slice::from_raw_parts(data, len)
    }
}

/// A decoded file, freed when dropped.
struct Decoded(*mut FenriirDecoded);

impl Decoded {
    unsafe fn load(raw: &[u8], file_type: i32, proj_key: i32) -> Result<Self, String> {
        unsafe {
            let mut error = slot();
            let decoded = fenriir_decoded_load(raw.as_ptr(), raw.len(), file_type, proj_key, &raw mut error);
            if decoded.is_null() {
                return Err(format!("decode: {error:?}"));
            }
            Ok(Self(decoded))
        }
    }
}

impl Drop for Decoded {
    fn drop(&mut self) {
        unsafe { fenriir_decoded_free(self.0) };
    }
}

/// A map, common-event file or `Game.dat` through JSON and back. Returns what to put in the archive
/// in its place.
unsafe fn check_model(raw: &[u8], file_type: i32) -> Result<Vec<u8>, String> {
    unsafe {
        let decoded = Decoded::load(raw, file_type, -1)?;
        let mut error = slot();

        let unchanged = take(fenriir_decoded_encode(decoded.0, ptr::null(), 0, &raw mut error));
        if unchanged != raw {
            return Err("an unchanged file does not re-encode to what was read".into());
        }

        let json = take(fenriir_decoded_to_json(decoded.0, &raw mut error));
        if error != FenriirError::Ok {
            return Err(format!("to_json: {error:?}"));
        }
        if take(fenriir_to_json(raw.as_ptr(), raw.len(), file_type, &raw mut error)) != json {
            return Err("the stateless JSON differs from the handle's".into());
        }

        let written = take(fenriir_from_json(
            json.as_ptr(),
            json.len(),
            file_type,
            flags_of(decoded.0),
            &raw mut error,
        ));
        if error != FenriirError::Ok {
            return Err(format!("from_json: {error:?}"));
        }
        if written != payload_of(decoded.0) {
            return Err("the JSON does not write back to the decoded bytes".into());
        }

        if file_type != GAME_DAT {
            take(fenriir_commands_json(decoded.0, &raw mut error));
            if error != FenriirError::Ok {
                return Err(format!("commands_json: {error:?}"));
            }
        }

        let encoded = take(fenriir_decoded_encode(
            decoded.0,
            written.as_ptr(),
            written.len(),
            &raw mut error,
        ));
        if encoded != raw {
            return Err("the JSON does not re-encode to what was read".into());
        }
        Ok(encoded)
    }
}

/// A database's two halves through JSON and back.
unsafe fn check_database(dat_raw: &[u8], project_raw: &[u8]) -> Result<(), String> {
    unsafe {
        let dat = Decoded::load(dat_raw, DATABASE, -1)?;
        let project = Decoded::load(project_raw, PROJECT, fenriir_decoded_proj_key(dat.0))?;
        let flags = flags_of(dat.0);
        let mut error = slot();

        let json = take(fenriir_database_decoded_to_json(dat.0, project.0, &raw mut error));
        if error != FenriirError::Ok {
            return Err(format!("to_json: {error:?}"));
        }
        let direct = take(fenriir_database_to_json(
            dat_raw.as_ptr(),
            dat_raw.len(),
            project_raw.as_ptr(),
            project_raw.len(),
            &raw mut error,
        ));
        if direct != json {
            return Err("the stateless JSON differs from the handles'".into());
        }

        for (half, raw, want_project) in [(&dat, dat_raw, false), (&project, project_raw, true)] {
            let written = take(fenriir_database_from_json(
                json.as_ptr(),
                json.len(),
                want_project,
                flags,
                &raw mut error,
            ));
            if error != FenriirError::Ok || written != payload_of(half.0) {
                return Err(format!(
                    "the JSON does not write back to the decoded bytes (project: {want_project})"
                ));
            }
            if take(fenriir_decoded_encode(
                half.0,
                written.as_ptr(),
                written.len(),
                &raw mut error,
            )) != raw
            {
                return Err(format!(
                    "the JSON does not re-encode to what was read (project: {want_project})"
                ));
            }
        }
        Ok(())
    }
}

/// Whether every byte `got` differs in from `want` sits in the padding after a stored file, which
/// the old packer left uninitialised. The one place a repack may differ.
unsafe fn only_padding_differs(archive: *const FenriirArchive, want: &[u8], got: &[u8]) -> bool {
    unsafe {
        if want.len() != got.len() {
            return false;
        }

        let mut info = std::mem::zeroed::<FenriirArchiveInfo>();
        fenriir_archive_info(archive, &raw mut info);

        let gaps: Vec<(u64, u64)> = (0..info.entry_count)
            .map(|index| {
                let mut entry = std::mem::zeroed::<FenriirEntryInfo>();
                fenriir_archive_entry_info(archive, index, &raw mut entry);
                let stored = if entry.has_huff_size {
                    entry.huff_size
                } else if entry.has_press_size {
                    entry.press_size
                } else {
                    entry.size
                };
                let end = info.data_start + entry.data_address + stored;
                (end, (end + 3) & !3)
            })
            .collect();

        want.iter()
            .zip(got)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .all(|(at, _)| gaps.iter().any(|&(from, to)| (from..to).contains(&(at as u64))))
    }
}

/// Every data file of one archive through the C API, then the archive repacked with them.
#[allow(
    clippy::option_if_let_else,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
unsafe fn check_archive(bytes: &[u8], extra_key: Option<&[u8]>, failures: &mut Vec<String>, name: &str) {
    unsafe {
        let mut fail = |what: String| failures.push(format!("{name}: {what}"));
        let mut error = slot();

        let (keys, lens) = match extra_key {
            Some(key) => (vec![key.as_ptr()], vec![key.len()]),
            None => (Vec::new(), Vec::new()),
        };
        let archive = fenriir_archive_open(
            bytes.as_ptr(),
            bytes.len(),
            keys.as_ptr(),
            lens.as_ptr(),
            keys.len(),
            &raw mut error,
        );
        if archive.is_null() {
            return fail(format!("open: {error:?}"));
        }

        let names: Vec<Vec<u8>> = (0..fenriir_archive_entry_count(archive))
            .map(|index| {
                let mut len = 0;
                let data = fenriir_archive_entry_name(archive, index, &raw mut len);
                std::slice::from_raw_parts(data, len).to_vec()
            })
            .collect();
        let by_name: HashMap<String, usize> = names
            .iter()
            .enumerate()
            .map(|(index, name)| (String::from_utf8_lossy(name).to_lowercase().replace('\\', "/"), index))
            .collect();

        let mut model_files = Vec::new();
        for (index, entry_name) in names.iter().enumerate() {
            let file_type = fenriir_classify(entry_name.as_ptr(), entry_name.len());
            if file_type < 0 || file_type == PROJECT || file_type == TILESET {
                continue;
            }

            let label = String::from_utf8_lossy(entry_name).into_owned();
            let raw = take(fenriir_archive_read(archive, index, &raw mut error));
            if error != FenriirError::Ok {
                fail(format!("{label}: read: {error:?}"));
                continue;
            }

            if file_type == DATABASE {
                let project = take(fenriir_project_name(
                    entry_name.as_ptr(),
                    entry_name.len(),
                    &raw mut error,
                ));
                let key = String::from_utf8_lossy(&project).to_lowercase().replace('\\', "/");
                let Some(&project_index) = by_name.get(&key) else {
                    fail(format!("{label}: no .project beside it"));
                    continue;
                };
                let project_raw = take(fenriir_archive_read(archive, project_index, &raw mut error));
                if let Err(what) = check_database(&raw, &project_raw) {
                    fail(format!("{label}: {what}"));
                }
            } else {
                debug_assert!(matches!(file_type, GAME_DAT | COMMON_EVENT | MAP));
                match check_model(&raw, file_type) {
                    Ok(encoded) => model_files.push((index, encoded)),
                    Err(what) => fail(format!("{label}: {what}")),
                }
            }
        }

        // Repacked as it is, and again with every file put back from its JSON.
        let repack = |files: &[(usize, Vec<u8>)], error: &mut FenriirError| {
            let builder = fenriir_archive_rebuild(archive, error);
            assert!(!builder.is_null());
            for (index, data) in files {
                let path = &names[*index];
                assert!(fenriir_builder_replace(
                    builder,
                    path.as_ptr(),
                    path.len(),
                    data.as_ptr(),
                    data.len(),
                    error
                ));
            }
            take(fenriir_builder_finish(builder, error))
        };

        let plain = repack(&[], &mut error);
        if error != FenriirError::Ok {
            fail(format!("repack: {error:?}"));
        } else if plain != bytes && !only_padding_differs(archive, bytes, &plain) {
            fail("an unchanged archive repacks to different bytes".into());
        }
        if repack(&model_files, &mut error) != plain {
            fail("an archive repacked with its files from JSON differs from the plain repack".into());
        }

        fenriir_archive_free(archive);
    }
}

/// The game's data files through the folder API, which finds the archives and databases itself.
unsafe fn check_datafiles(dir: &Path, failures: &mut Vec<String>) {
    unsafe {
        let mut fail = |what: String| failures.push(format!("{}: {what}", dir.display()));
        let mut error = slot();

        let path = CString::new(dir.to_string_lossy().into_owned()).unwrap();
        let game = fenriir_game_open(path.as_ptr(), &raw mut error);
        if game.is_null() {
            return fail(format!("game_open: {error:?}"));
        }

        let files = fenriir_datafiles_load(game, ptr::null(), ptr::null(), 0, &raw mut error);
        if files.is_null() {
            fail(format!("datafiles_load: {error:?}"));
        } else {
            for index in 0..fenriir_datafiles_count(files) {
                let file_type = fenriir_datafiles_file_type(files, index);
                let mut len = 0;
                let name = fenriir_datafiles_name(files, index, &raw mut len);
                let name = String::from_utf8_lossy(std::slice::from_raw_parts(name, len)).into_owned();

                let decoded = fenriir_datafiles_decode(files, index, &raw mut error);
                if decoded.is_null() {
                    fail(format!("{name}: decode: {error:?}"));
                    continue;
                }
                fenriir_decoded_free(decoded);

                if file_type != PROJECT && file_type != TILESET {
                    take(fenriir_datafiles_to_json(files, index, &raw mut error));
                    if error != FenriirError::Ok {
                        fail(format!("{name}: to_json: {error:?}"));
                    }
                }
            }

            let dictionary = fenriir_datafiles_wolfx_dictionary(files, &raw mut error);
            if dictionary.is_null() {
                fail(format!("wolfx dictionary: {error:?}"));
            }
            fenriir_dictionary_free(dictionary);
            fenriir_datafiles_free(files);
        }
        fenriir_game_free(game);
    }
}

#[test]
fn every_game_in_fenriir_test_game_round_trips_through_the_c_api() {
    let Some(games) = std::env::var_os("FENRIIR_TEST_GAME") else {
        eprintln!("skipping: FENRIIR_TEST_GAME is unset");
        return;
    };

    let mut failures = Vec::new();
    for folder in std::env::split_paths(&games) {
        for dir in fixture_check::discover(&folder) {
            let game = Game::open(&dir).unwrap_or_else(|err| panic!("{err}"));
            let pro_key = game
                .pro_archive_key()
                .transpose()
                .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
                .map(|key| key.key_buffer());

            for path in game.data_archives() {
                let bytes = std::fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
                // A Pro game's carrier is no archive of its own, and opens under no key.
                if fenriir_core::game::is_carrier(path) {
                    continue;
                }
                let name = path.display().to_string();
                unsafe { check_archive(&bytes, pro_key.as_deref(), &mut failures, &name) };
            }
            unsafe { check_datafiles(&dir, &mut failures) };
        }
    }

    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
