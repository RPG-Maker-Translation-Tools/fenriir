//! The in-memory half of opening a game: an archive's names are classified, its data files are
//! gathered, decoded one by one and all together, and parsed.

use fenriir::{
    dxa::detect,
    game::{self, DataFiles},
    rpg::coder::FileType,
};

/// Keys of the fixtures and seeds.
/// The last one is three times the v8 key: a ChaCha20 Pro archive (crypt version `0xC8`) carries its nonce in the key too.
const KEYS: [&[u8]; 4] = [
    b"fenriir-v5-test-key",
    b"fenriir-v6-test-key",
    b"fenriir-v8-test-key",
    b"fenriir-v8-test-keyfenriir-v8-test-keyfenriir-v8-test-key",
];

/// Bounds the work a single input can cost; the library's own limits are what's under test.
const MAX_TOTAL: u64 = 8 << 20;

fn main() {
    afl::fuzz!(|data: &[u8]| run(data));
}

fn run(data: &[u8]) {
    let Ok((archive, _)) = detect::open(data, &KEYS) else {
        return;
    };
    let mut total = 0u64;
    for entry in archive.entries() {
        total = total.saturating_add(entry.size);
        // Only the name logic needs no contents.
        let name = game::entry_name(&entry.path, archive.char_code_format());
        let _ = game::classify(&name);
    }
    if total > MAX_TOTAL {
        return;
    }

    let mut files = DataFiles::new();
    if files.add_archive(&archive, None).is_err() {
        return;
    }
    let _ = files.wolfx_dictionary();

    let raw = files.raw();
    for index in 0..raw.len() {
        let _ = game::decode_file(raw, index);
        let _ = files.decode_database(index);
    }
    assert!(
        game::decode_file(raw, raw.len()).is_err(),
        "an index past the end is an error"
    );

    let Ok(decoded) = files.decode_all() else {
        return;
    };
    for file in &decoded {
        match file.file_type {
            FileType::Map => drop(game::parse_map(file.name, &file.decoded)),
            FileType::CommonEvent => drop(game::parse_common_events(file.name, &file.decoded)),
            FileType::GameDat => drop(game::parse_game_dat(file.name, &file.decoded)),
            FileType::DataBase | FileType::Project | FileType::TileSetData => {}
        }
    }
    let _ = game::wolfx_dictionary(&decoded);
}
