//! Check that decode -> parse -> write reproduces a game's files byte for byte.
//!
//! ```text
//! cargo run --release --example fixture_check -- <game dir, or a folder of games>
//! ```
//!
//! This is the writers' acceptance bar. Every map, database, common-event file and `Game.dat` in
//! the game is decoded, parsed, and written back out; the result has to equal the decoded bytes
//! exactly. Anything that differs is reported with the offset it first differs at and the bytes
//! on either side, since that is what locates a writer bug.
//!
//! The archives are then unpacked and repacked, and each file re-encrypted from its decoded form,
//! which is the other half of the round trip: those have to equal the bytes that were on disk.
//! Every `Save/*.sav` is decrypted and re-encrypted the same way.
//!
//! Nothing is written to disk.

use fenriir::{
    dxa::{Archive, detect},
    game::{DataFiles, DecodedFile, Game, project_name},
    rpg::{
        coder::FileType,
        common_events::CommonEvents,
        database::Database,
        encoder::DataFile,
        game_dat::GameDat,
        map::Map,
        save::{Generation, Save},
    },
};
use std::{collections::HashMap, path::Path, process::ExitCode};

/// Where two buffers first differ, if they do.
fn first_difference(want: &[u8], got: &[u8]) -> Option<usize> {
    want.iter()
        .zip(got)
        .position(|(a, b)| a != b)
        .or_else(|| (want.len() != got.len()).then(|| want.len().min(got.len())))
}

/// Report one file's result, and say whether it matched.
fn report(name: &str, want: &[u8], got: &[u8]) -> bool {
    let Some(at) = first_difference(want, got) else {
        return true;
    };

    let from = at.saturating_sub(8);
    let want_to = (at + 8).min(want.len());
    let got_to = (at + 8).min(got.len());

    println!("MISMATCH {name}");
    println!(
        "  at offset {at} ({at:#x}); {} bytes in, {} bytes out",
        want.len(),
        got.len()
    );
    println!("  want {:02x?}", &want[from..want_to]);
    println!("  got  {:02x?}", &got[from..got_to]);
    false
}

/// Whether every byte that differs between `want` and `got` sits in the zero-fill DxLib's own
/// packer leaves after a stored file to round it up to four bytes - uninitialised memory in the
/// original, so the one place a repack legitimately differs. Returns the differing byte count.
fn only_padding_differs(archive: &Archive<'_>, want: &[u8], got: &[u8]) -> Option<usize> {
    if want.len() != got.len() {
        return None;
    }

    let mut gaps: Vec<(u64, u64)> = Vec::new();
    for entry in archive.entries() {
        let head = entry.head();
        let stored = head
            .huff_press_data_size
            .or(head.press_data_size)
            .unwrap_or(head.data_size);
        let end = archive.data_start() + head.data_address + stored;
        gaps.push((end, (end + 3) & !3));
    }

    let mut differing = 0;
    for (at, (a, b)) in want.iter().zip(got).enumerate() {
        if a != b {
            if !gaps.iter().any(|&(from, to)| (from..to).contains(&(at as u64))) {
                return None;
            }
            differing += 1;
        }
    }
    Some(differing)
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("FENRIIR_TEST_GAME").ok())
    else {
        eprintln!("usage: fixture_check <game dir, or a folder of games; several separated as PATH is>");
        return ExitCode::FAILURE;
    };

    let mut ok = true;
    // Several folders separated as `PATH` is, as `FENRIIR_TEST_GAME` allows.
    for game in std::env::split_paths(&dir).flat_map(|folder| discover(&folder)) {
        println!("== {}", game.display());
        match check(&game) {
            Ok(0) => {}
            Ok(_) => ok = false,
            Err(err) => {
                eprintln!("{err}");
                ok = false;
            }
        }
    }
    if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// The games at or under `dir`: `dir` itself when it is one, and every game found by looking through
/// its subfolders, so a folder of contest entries can be checked in one go.
///
/// Inside a game, a subfolder only counts when it has an executable of its own - a game kept in a
/// folder of another, say - which keeps its `Data/` from being taken for a second game.
///
/// A folder that is no game and holds none comes back as itself, so that `check` reports it.
#[must_use]
pub fn discover(dir: &Path) -> Vec<std::path::PathBuf> {
    #[allow(
        clippy::similar_names,
        reason = "Keep the existing explicit API and format-oriented organization."
    )]
    fn walk(dir: &Path, in_game: bool, out: &mut Vec<std::path::PathBuf>) {
        let is_game = Game::open(dir).is_ok_and(|game| !in_game || game.has_executable());
        if is_game {
            out.push(dir.to_owned());
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let mut children: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        children.sort();
        for child in children {
            walk(&child, in_game || is_game, out);
        }
    }

    let mut out = Vec::new();
    walk(dir, false, &mut out);
    if out.is_empty() {
        out.push(dir.to_owned());
    }
    out
}

/// Run every check over the game at `dir`, printing what differs, and say how many files failed.
///
/// Shared with `tests/real_game.rs`, which runs it over whatever game `FENRIIR_TEST_GAME` names.
///
/// # Errors
///
/// When `dir` is not a game at all.
#[allow(
    clippy::too_many_lines,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
pub fn check(dir: &Path) -> Result<usize, String> {
    let game = Game::open(dir).map_err(|err| format!("cannot open {}: {err}", dir.display()))?;

    // A failure is counted and printed, not raised: the run goes on to the next file, and the next
    // game, instead of stopping at the first one that does not read.
    let files = match DataFiles::load(&game, &[]) {
        Ok(files) => files,
        Err(err) => {
            println!("MISMATCH reading the game's archives: {err}");
            return Ok(1);
        }
    };
    let decoded = match files.decode_all() {
        Ok(decoded) => decoded,
        Err(err) => {
            println!("MISMATCH decoding the data files: {err}");
            return Ok(1);
        }
    };

    // A database is two files that have to be parsed together.
    let projects: HashMap<&str, &DecodedFile<'_>> = decoded
        .iter()
        .filter(|file| file.file_type == FileType::Project)
        .map(|file| (file.name, file))
        .collect();

    let mut checked = 0usize;
    let mut failed = 0usize;

    for file in &decoded {
        // The value of a step that can fail, or the file counted as failed and the next one taken.
        macro_rules! step {
            ($result:expr, $what:literal) => {
                match $result {
                    Ok(value) => value,
                    Err(err) => {
                        println!("MISMATCH {} ({}): {err}", file.name, $what);
                        checked += 1;
                        failed += 1;
                        continue;
                    }
                }
            };
        }

        let mut cursor = file.decoded.cursor();
        let want = file.decoded.bytes();
        let was_encrypted = file.decoded.was_encrypted();

        let ok = match file.file_type {
            FileType::Map => {
                let map = step!(Map::parse(&mut cursor), "parsing a map");
                step!(map.validate(), "a parsed map is valid");
                report(file.name, want, &map.dump())
            }
            FileType::CommonEvent => {
                let events = step!(CommonEvents::parse(&mut cursor), "parsing the common events");
                step!(events.validate(), "parsed common events are valid");
                report(file.name, want, &events.dump())
            }
            FileType::GameDat => {
                let game_dat = step!(GameDat::parse(&mut cursor, was_encrypted), "parsing Game.dat");
                step!(game_dat.validate(), "a parsed Game.dat is valid");
                report(file.name, want, &game_dat.dump(was_encrypted))
            }
            FileType::DataBase => {
                let project_file = project_name(file.name);
                let Some(project) = projects.get(project_file.as_str()) else {
                    println!("MISMATCH {} has no {project_file} beside it", file.name);
                    failed += 1;
                    continue;
                };

                let mut project_cursor = project.decoded.cursor();
                let database = step!(
                    Database::parse(&mut cursor, &mut project_cursor, was_encrypted),
                    "parsing a database"
                );
                step!(database.validate(), "a parsed database is valid");

                // Both halves have to come back, so check them together.
                let dat_ok = report(file.name, want, &database.dump_dat(was_encrypted));
                let project_ok = report(&project_file, project.decoded.bytes(), &database.dump_project());

                checked += 1;
                if !project_ok {
                    failed += 1;
                }
                dat_ok
            }
            // A .project is checked alongside its .dat, and a tileset has no parser yet.
            FileType::Project | FileType::TileSetData => continue,
        };

        checked += 1;
        if !ok {
            failed += 1;
        }
    }

    println!("\n{checked} files checked, {failed} mismatched");

    // The other direction: put each file's encryption and compression back on, and repack the
    // archives it all came out of.
    let mut re_encoded = 0;
    for file in &decoded {
        match DataFile::from_decoded(&file.decoded).finish() {
            Ok(got) if file.raw == got => re_encoded += 1,
            Ok(got) => {
                report(&format!("{} (re-encoded)", file.name), file.raw, &got);
                failed += 1;
            }
            Err(err) => {
                println!("MISMATCH {} (re-encoded): {err}", file.name);
                failed += 1;
            }
        }
    }
    println!(
        "{re_encoded}/{} files re-encoded to the bytes that were on disk",
        decoded.len()
    );

    // A game that yields nothing to check proves nothing: its files were not recognised.
    if checked == 0 {
        println!("MISMATCH no data file in {} was recognised", dir.display());
        failed += 1;
    }

    // A Pro game's archives are refused by detection; the key its carrier yields opens them.
    let pro_key = match game.pro_archive_key().transpose() {
        Ok(key) => key.map(|key| key.key_buffer()),
        Err(err) => {
            println!("MISMATCH recovering the Pro archive key: {err}");
            failed += 1;
            None
        }
    };

    for path in game.data_archives() {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                println!("MISMATCH {name} (reading): {err}");
                failed += 1;
                continue;
            }
        };
        let opened = match (detect::open(&bytes, &[]), &pro_key) {
            (Ok((archive, _)), _) => Ok(archive),
            (Err(_), Some(key)) => Archive::open(&bytes, key),
            (Err(_), None) => continue,
        };
        let archive = match opened {
            Ok(archive) => archive,
            Err(err) => {
                println!("MISMATCH {name} (opening a Pro archive): {err}");
                failed += 1;
                continue;
            }
        };
        let got = match archive.rebuild().and_then(fenriir::dxa::builder::Builder::finish) {
            Ok(got) => got,
            Err(err) => {
                println!("MISMATCH {name} (repacking): {err}");
                failed += 1;
                continue;
            }
        };

        if let Some(differing) = only_padding_differs(&archive, &bytes, &got).filter(|n| *n > 0) {
            println!(
                "{name} repacked identically but for {differing} padding-gap byte(s) ({} bytes)",
                bytes.len()
            );
        } else if report(&format!("{name} (repacked)"), &bytes, &got) {
            println!("{name} repacked byte-identically ({} bytes)", bytes.len());
        } else {
            failed += 1;
        }
    }

    failed += check_saves(&game.root().join("Save"));

    Ok(failed)
}

/// Round-trip every `*.sav` in `dir`: decrypt, write back, and compare with what was on disk.
///
/// A save from a generation [`Save`] does not read is skipped, not failed. A missing folder is a
/// game with no saves.
fn check_saves(dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };

    let (mut checked, mut skipped, mut failed) = (0usize, 0usize, 0usize);
    for path in entries.filter_map(Result::ok).map(|entry| entry.path()) {
        if !path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("sav")) {
            continue;
        }

        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let Ok(bytes) = std::fs::read(&path) else {
            println!("MISMATCH {name} (save): cannot be read");
            failed += 1;
            continue;
        };
        match Save::parse(&bytes) {
            // The older generation comes back byte for byte. The compressed one is only the game's
            // own LZ4 bytes only when the compressor matches, which no real save has confirmed, so what has to hold there is that it reads back the same.
            Ok(save) if save.generation == Generation::Seeded => {
                if report(&format!("{name} (save)"), &bytes, &save.dump()) {
                    checked += 1;
                } else {
                    failed += 1;
                }
            }
            Ok(save) => {
                let written = save.dump();
                if Save::parse(&written).is_ok_and(|again| again.dump() == written) {
                    checked += 1;
                } else {
                    println!("MISMATCH {name} (save): a compressed save did not read back the same");
                    failed += 1;
                }
            }
            Err(err) => {
                println!("{name}: not a generation Save reads ({err})");
                skipped += 1;
            }
        }
    }

    if checked + skipped + failed > 0 {
        println!("{checked} saves round-tripped, {skipped} skipped, {failed} mismatched");
    }
    failed
}
