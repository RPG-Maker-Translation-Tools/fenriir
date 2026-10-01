//! A tour of the high-level API: open a game, decode its data files, parse each one.
//!
//! ```text
//! cargo run --release --example inspect -- <game dir>
//! ```
//!
//! This is the `game` module end to end - `Game::open` finds the data folder and its archives,
//! `DataFiles::load` reads and decrypts every recognised file, `decode_all` undoes each one's own
//! encryption and compression, and the four `parse_*` functions turn the result into typed data.
//! Nothing is written to disk.
//!
//! For the lower-level pieces underneath this - opening one archive directly, decoding a single
//! file - see the crate's other examples and `game.rs` itself.

use fenriir::{
    game::{DataFiles, DecodedFile, Game, parse_common_events, parse_database, parse_game_dat, parse_map},
    rpg::coder::FileType,
};
use std::path::Path;

#[allow(
    clippy::option_if_let_else,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: inspect <game dir>");
        std::process::exit(2);
    });

    let game = Game::open(Path::new(&dir)).expect("opening the game");
    println!(
        "root {}, data folder {}, {} archive(s), Pro: {}",
        game.root().display(),
        game.data_folder().display(),
        game.archives().len(),
        game.is_pro(),
    );

    if let Some(result) = game.pro_archive_key() {
        match result {
            Ok(key) => println!("  Pro archive key recovered ({:?})", key.version),
            Err(e) => println!("  Pro archive key: {e}"),
        }
    }

    let files = DataFiles::load(&game, &[]).expect("reading the game's archives");
    let decoded = files.decode_all().expect("decoding the data files");

    let (mut maps, mut events, mut commands, mut failed) = (0usize, 0usize, 0usize, 0usize);

    // A database is two files, so its .dat is matched against its .project by name before either
    // is parsed.
    let projects: std::collections::HashMap<&str, &DecodedFile<'_>> = decoded
        .iter()
        .filter(|file| file.file_type == FileType::Project)
        .map(|file| (file.name, file))
        .collect();

    for file in &decoded {
        let summary = match file.file_type {
            FileType::Map => parse_map(file.name, &file.decoded).map(|m| {
                maps += 1;
                events += m.events.len();
                commands += m
                    .events
                    .iter()
                    .flat_map(|e| &e.pages)
                    .map(|p| p.commands.len())
                    .sum::<usize>();
                format!("map {}x{}, {} events", m.width, m.height, m.events.len())
            }),
            FileType::CommonEvent => parse_common_events(file.name, &file.decoded).map(|c| {
                commands += c.events.iter().map(|e| e.commands.len()).sum::<usize>();
                format!("{} common events", c.events.len())
            }),
            FileType::GameDat => parse_game_dat(file.name, &file.decoded).map(|g| format!("title {:?}", g.title)),
            FileType::DataBase => {
                let project_file = fenriir::game::project_name(file.name);
                match projects.get(project_file.as_str()) {
                    Some(project) => parse_database(file.name, &file.decoded, &project.decoded)
                        .map(|d| format!("{} types", d.types.len())),
                    None => Ok("no matching .project; skipped".to_owned()),
                }
            }
            // A .project is consumed alongside its .dat above, and a tileset has no parser yet.
            FileType::Project | FileType::TileSetData => continue,
        };

        match summary {
            Ok(summary) => println!("  ok   {}: {summary}", file.name),
            Err(e) => {
                println!("  FAIL {}: {e}", file.name);
                failed += 1;
            }
        }
    }

    // The dictionary a .wolfx file's key, magic string and magic int would be cracked from.
    let dictionary = fenriir::game::wolfx_dictionary(&decoded).expect("harvesting the wolfx dictionary");
    println!(
        "wolfx dictionary: {} keys, {} string variables, {} int variables",
        dictionary.keys.len(),
        dictionary.string_values.len(),
        dictionary.int_values.len(),
    );

    println!("{maps} maps, {events} events, {commands} commands, {failed} failures");
}
