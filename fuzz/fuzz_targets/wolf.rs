//! Wolf RPG data files and saves. The raw input is read as every file type, so any real game file is a seed.
//!
//! Whatever parses must survive the round trips a translation makes: its dump reads back to the same dump, and so
//! does its JSON.

use fenriir::rpg::{
    coder::{Cursor, Decoded, FileType},
    common_events::CommonEvents,
    database::Database,
    encoder::DataFile,
    game_dat::GameDat,
    map::Map,
    save::{RawSave, Save},
};

/// `$value` must dump (`$dump`) to bytes that parse back (`$parse`, given the bytes) to the same dump, and its JSON
/// must deserialize, validate and dump to the same bytes. A macro, since the parsed type borrows from its bytes.
macro_rules! stable {
    ($what:literal, $value:expr, $type:ty, |$v:ident| $dump:expr, |$bytes:ident| $parse:expr) => {{
        let $v = &$value;
        let dumped = $dump;
        {
            let $bytes = &dumped[..];
            let back: $type = $parse.expect(concat!("a dumped ", $what, " reads back"));
            let $v = &back;
            assert!($dump == dumped, concat!($what, " dump is stable"));
        }
        let json = serde_json::to_vec($v).expect(concat!($what, " serializes"));
        let back: $type = serde_json::from_slice(&json).expect(concat!($what, " JSON reads back"));
        back.validate().expect(concat!($what, " from JSON validates"));
        let $v = &back;
        assert!($dump == dumped, concat!($what, " JSON round trip"));
    }};
}

fn main() {
    afl::fuzz!(|data: &[u8]| {
        single_files(data);
        database(data);
        if let Ok(raw) = RawSave::parse(data) {
            let dumped = raw.dump();
            let back = RawSave::parse(&dumped).expect("a dumped raw save reads back");
            assert!(back.dump() == dumped, "raw save dump is stable");
        }
        if let Ok(save) = Save::parse(data) {
            stable!("save", save, Save, |v| v.dump(), |bytes| Save::parse(bytes));
        }
    });
}

fn reencode_round_trip(decoded: &Decoded<'_>, file_type: FileType, key: Option<u16>) {
    let reencoded = DataFile::from_decoded(decoded)
        .finish()
        .expect("decoded file re-encodes");
    let back = Decoded::load(&reencoded, file_type, key).expect("re-encoded file decodes");
    assert!(back.bytes() == decoded.bytes(), "DataFile round trip");
}

fn single_files(data: &[u8]) {
    // A project key, for the files that need one, taken from the last byte without consuming it.
    let key = data
        .last()
        .filter(|&&byte| byte & 0x80 != 0)
        .map(|&byte| u16::from(byte) * 257);

    if let Ok(decoded) = Decoded::load(data, FileType::Map, None) {
        reencode_round_trip(&decoded, FileType::Map, None);
        if let Ok(map) = Map::parse(&mut decoded.cursor()) {
            let utf8 = decoded.is_utf8();
            stable!("map", map, Map, |v| v.dump(), |bytes| Map::parse(&mut Cursor::new(
                bytes, utf8
            )));
        }
    }
    if let Ok(decoded) = Decoded::load(data, FileType::CommonEvent, None) {
        reencode_round_trip(&decoded, FileType::CommonEvent, None);
        if let Ok(events) = CommonEvents::parse(&mut decoded.cursor()) {
            let utf8 = decoded.is_utf8();
            stable!("common events", events, CommonEvents, |v| v.dump(), |bytes| {
                CommonEvents::parse(&mut Cursor::new(bytes, utf8))
            });
        }
    }
    if let Ok(decoded) = Decoded::load(data, FileType::GameDat, None) {
        reencode_round_trip(&decoded, FileType::GameDat, None);
        let encrypted = decoded.was_encrypted();
        if let Ok(game_dat) = GameDat::parse(&mut decoded.cursor(), encrypted) {
            let utf8 = decoded.is_utf8();
            stable!("Game.dat", game_dat, GameDat, |v| v.dump(encrypted), |bytes| {
                GameDat::parse(&mut Cursor::new(bytes, utf8), encrypted)
            });
        }
    }
    if let Ok(decoded) = Decoded::load(data, FileType::Project, key) {
        reencode_round_trip(&decoded, FileType::Project, key);
    }
    if let Ok(decoded) = Decoded::load(data, FileType::TileSetData, None) {
        reencode_round_trip(&decoded, FileType::TileSetData, None);
    }
    // The Wolf 2.x reading a non-Pro game's tileset falls back to.
    let _ = Decoded::load_legacy(data, FileType::TileSetData);
}

/// A database is two files: the input is `.dat`, `.project`, then the `u16` length of the `.dat`.
fn database(data: &[u8]) {
    let Some((files, &[low, high])) = data.split_last_chunk::<2>() else {
        return;
    };
    let (dat, project) = files.split_at(usize::from(u16::from_le_bytes([low, high])).min(files.len()));

    let Ok(dat) = Decoded::load(dat, FileType::DataBase, None) else {
        return;
    };
    let Ok(project) = Decoded::load(project, FileType::Project, dat.proj_key()) else {
        return;
    };

    let encrypted = dat.was_encrypted();
    let Ok(database) = Database::parse(&mut dat.cursor(), &mut project.cursor(), encrypted) else {
        return;
    };
    // Both halves are compared as one buffer, split where the `.dat` ends.
    let (dat_utf8, project_utf8) = (dat.is_utf8(), project.is_utf8());
    let dat_len = database.dump_dat(encrypted).len();
    stable!(
        "database",
        database,
        Database,
        |v| [v.dump_dat(encrypted), v.dump_project()].concat(),
        |bytes| {
            let (dat, project) = bytes.split_at(dat_len);
            Database::parse(
                &mut Cursor::new(dat, dat_utf8),
                &mut Cursor::new(project, project_utf8),
                encrypted,
            )
        }
    );
}
