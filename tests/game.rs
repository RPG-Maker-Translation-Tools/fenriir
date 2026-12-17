#![cfg(feature = "std")]

use fenriir::{
    game::{self, DataFiles, Game},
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

    // `decode_file` applies the same project-key pairing and tileset fallback, one file at a time.
    for (index, file) in decoded.iter().enumerate() {
        let single = game::decode_file(data_files.raw(), index).unwrap();
        assert_eq!(single.bytes(), file.decoded.bytes(), "{}", file.name);
        assert_eq!(single.is_pro(), file.decoded.is_pro(), "{}", file.name);
    }
    assert!(matches!(
        game::decode_file(data_files.raw(), decoded.len()),
        Err(fenriir::error::WolfError::Invalid { .. })
    ));

    let dat = decoded.iter().find(|f| f.file_type == FileType::DataBase).unwrap();
    let proj = decoded.iter().find(|f| f.file_type == FileType::Project).unwrap();
    let parsed_db = game::parse_database(dat.name, &dat.decoded, &proj.decoded).unwrap();
    assert!(parsed_db.types.is_empty());

    let game_dat = decoded.iter().find(|f| f.file_type == FileType::GameDat).unwrap();
    assert!(game::parse_game_dat(game_dat.name, &game_dat.decoded).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn data_files_in_memory_replace_by_name_and_ignore_broken_databases_for_wolfx() {
    let seed = |name| std::fs::read(format!("{}/fuzz/seeds/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let mut files = DataFiles::new();
    assert!(files.add("MapData\\Map001.mps", vec![0]));
    assert!(files.add("mapdata/map001.mps", seed("map.mps")));
    assert!(files.add("BasicData/DataBase.dat", vec![1]));
    assert!(!files.add("notes.txt", Vec::new()));
    assert_eq!(files.raw().len(), 2);
    assert!(files.wolfx_dictionary().is_ok());
    assert!(files.decode_database(0).is_none());
}

#[test]
fn data_files_keep_names_sorted_and_let_archives_beat_loose_files() {
    use fenriir::dxa::{builder::Builder, detect, header::Generation};

    let names = |files: &DataFiles| files.raw().iter().map(|(name, ..)| name.clone()).collect::<Vec<_>>();

    let mut files = DataFiles::new();
    assert!(files.add("MapData\\b.mps", vec![1]));
    assert!(files.add("MapData/a.mps", vec![2]));
    assert!(!files.add("readme.txt", vec![3]), "only data files are kept");
    // Same name ignoring case: replaced in place, under the new spelling.
    assert!(files.add("mapdata/A.MPS", vec![4]));
    assert_eq!(names(&files), ["MapData/b.mps", "mapdata/A.MPS"]);
    assert_eq!(files.raw().len(), 2);

    let mut builder = Builder::new(Generation::V8).key(b"k");
    builder.insert(b"A.mps", vec![9]).unwrap();
    builder.insert(b"c.mps", vec![8]).unwrap();
    builder.insert(b"x.png", vec![7]).unwrap();
    let bytes = builder.finish().unwrap();
    let (archive, _) = detect::open(&bytes, &[b"k"]).unwrap();

    assert_eq!(
        files.add_archive(&archive, Some("MapData")).unwrap(),
        2,
        "the png is no data file"
    );
    assert_eq!(files.raw().len(), 3);
    let held = |files: &DataFiles, name: &str| {
        files
            .raw()
            .iter()
            .find(|(have, ..)| have.eq_ignore_ascii_case(name))
            .map(|file| file.2.clone())
    };
    assert_eq!(
        held(&files, "MapData/a.mps"),
        Some(vec![9]),
        "the archive replaced the loose file"
    );
    assert_eq!(held(&files, "MapData/c.mps"), Some(vec![8]));

    assert!(
        !files.add("MAPDATA/a.mps", vec![5]),
        "a loose file does not replace an archive's"
    );
    assert_eq!(held(&files, "MapData/a.mps"), Some(vec![9]));
    assert!(
        files.raw().windows(2).all(|pair| pair[0].0 <= pair[1].0),
        "sorted by name"
    );
}

#[test]
fn add_archive_refuses_two_data_files_that_differ_only_in_case() {
    use fenriir::dxa::{
        builder::{Builder, Dir, File, Node},
        detect,
        header::Generation,
    };

    let file = |name: &[u8]| {
        Node::File(File {
            name: name.to_vec(),
            attributes: 0,
            time: [0; 3],
            data: vec![1],
        })
    };
    let mut builder = Builder::new(Generation::V8).key(b"k");
    builder.set_root(Dir {
        children: vec![file(b"a.mps"), file(b"A.MPS")],
        ..Dir::default()
    });
    let bytes = builder.finish().unwrap();
    let (archive, _) = detect::open(&bytes, &[b"k"]).unwrap();

    let mut files = DataFiles::new();
    assert!(files.add_archive(&archive, None).is_err());
    assert!(files.raw().is_empty(), "nothing is added");
}
