//! The filesystem-level API's self-contained parts: what counts as a game, and which entries Wolf
//! treats as data files. Running the whole thing over a real game is `tests/real_game.rs`.
#![cfg(feature = "std")]

use fenriir::{
    game::{self, Game},
    rpg::coder::FileType,
};

#[test]
fn rejects_a_directory_that_is_not_a_game() {
    let dir = std::env::temp_dir().join("fenriir_not_a_game");
    std::fs::create_dir_all(&dir).unwrap();

    match Game::open(&dir) {
        Err(game::GameError::NotAGame(path)) => assert_eq!(path, dir),
        other => panic!("expected NotAGame, got {other:?}", other = other.map(|_| "a game")),
    }
}

#[test]
fn classify_matches_wolfs_own_rules() {
    assert_eq!(game::classify("MapData/001.mps"), Some(FileType::Map));
    assert_eq!(game::classify("BasicData/Game.dat"), Some(FileType::GameDat));
    assert_eq!(game::classify("BasicData/CommonEvent.dat"), Some(FileType::CommonEvent));
    assert_eq!(game::classify("BasicData/DataBase.dat"), Some(FileType::DataBase));
    assert_eq!(game::classify("BasicData/DataBase.project"), Some(FileType::Project));

    // Not a database despite its name and its paired .project.
    assert_eq!(game::classify("BasicData/SysDataBaseBasic.dat"), None);
    assert_eq!(game::classify("BasicData/icon000.png"), None);
}

#[test]
fn project_name_pairs_a_dat_with_its_project() {
    assert_eq!(
        game::project_name("BasicData/DataBase.dat"),
        "BasicData/DataBase.project"
    );
    assert_eq!(game::project_name("no-extension"), "no-extension");
}

#[test]
#[allow(
    clippy::assert_is_empty,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
fn data_files_decode_all_and_parse_database_and_game_dat() {
    let dir = std::env::temp_dir().join("fenriir_game_decode_test");
    let _ = std::fs::remove_dir_all(&dir);
    let basic = dir.join("data").join("BasicData");
    std::fs::create_dir_all(&basic).unwrap();

    // Minimal valid plain DataBase.dat (dump_dat(false) already starts with MAGIC)
    let empty_db = fenriir::rpg::database::Database {
        is_utf8: true,
        version: 0xC1,
        types: vec![],
    };
    let db_dat = empty_db.dump_dat(false);
    std::fs::write(basic.join("DataBase.dat"), &db_dat).unwrap();

    // Minimal valid plain DataBase.project (dump_project() directly)
    let db_proj = empty_db.dump_project();
    std::fs::write(basic.join("DataBase.project"), &db_proj).unwrap();

    // TileSetData.dat with Pro lookalike bytes [1]=0x50, [5]=0x55 so decode_all falls back to legacy
    let mut tileset_bytes = vec![0u8; 32];
    tileset_bytes[1] = 0x50;
    tileset_bytes[5] = 0x55;
    std::fs::write(basic.join("TileSetData.dat"), &tileset_bytes).unwrap();

    // Minimal valid plain Game.dat -> parse_game_dat error path on short payload
    std::fs::write(basic.join("Game.dat"), [0x00, 0x01, 0x02]).unwrap();

    let g = Game::open(&dir).unwrap();
    let data_files = game::DataFiles::load(&g, &[]).unwrap();
    let decoded = data_files.decode_all().unwrap();

    let tileset = decoded.iter().find(|f| f.file_type == FileType::TileSetData).unwrap();
    assert!(!tileset.decoded.is_pro());

    let dat = decoded.iter().find(|f| f.file_type == FileType::DataBase).unwrap();
    let proj = decoded.iter().find(|f| f.file_type == FileType::Project).unwrap();
    let parsed_db = game::parse_database(dat.name, &dat.decoded, &proj.decoded).unwrap();
    assert!(parsed_db.types.is_empty());

    let game_dat = decoded.iter().find(|f| f.file_type == FileType::GameDat).unwrap();
    assert!(game::parse_game_dat(game_dat.name, &game_dat.decoded).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
