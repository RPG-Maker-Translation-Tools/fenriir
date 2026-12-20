#![cfg(target_arch = "wasm32")]

mod common;

use common::*;
use fenriir_wasm::{Archive, DataFiles, Decoded, FileType, classify_name, is_carrier, parse_database, project_name};
use js_sys::JSON;
use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

fn json(value: &JsValue) -> String {
    String::from(JSON::stringify(value).expect("serialisable"))
}

#[wasm_bindgen_test]
fn names_say_what_a_file_is() {
    assert_eq!(classify_name("MapData/Map001.mps"), Some(FileType::Map));
    assert_eq!(classify_name("MapData\\MAP002.MPS"), Some(FileType::Map));
    assert_eq!(classify_name("BasicData/Game.dat"), Some(FileType::GameDat));
    assert_eq!(classify_name("BasicData/CommonEvent.dat"), Some(FileType::CommonEvent));
    assert_eq!(classify_name("BasicData/DataBase.dat"), Some(FileType::DataBase));
    assert_eq!(classify_name("BasicData/DataBase.project"), Some(FileType::Project));
    assert_eq!(classify_name("BasicData/TileSetData.dat"), Some(FileType::TileSetData));
    // Not a database, despite its name and its paired `.project`.
    assert_eq!(classify_name("BasicData/SysDataBaseBasic.dat"), None);
    assert_eq!(classify_name("readme.txt"), None);

    assert_eq!(project_name("BasicData/DataBase.dat"), "BasicData/DataBase.project");
    assert_eq!(project_name("BasicData/DATABASE.DAT"), "BasicData/DATABASE.project");
    assert_eq!(project_name("no_extension"), "no_extension");

    for carrier in [
        "Data/Game.wolf",
        "Data/List.dat",
        "x/data2.bin",
        "GameFile",
        "BasicData2.wolf",
    ] {
        assert!(is_carrier(carrier), "{carrier}");
    }
    for other in ["Data/Map.wolf", "Data.wolf", "Game2.wolf"] {
        assert!(!is_carrier(other), "{other}");
    }
}

fn loose() -> DataFiles {
    let mut files = DataFiles::new();
    for (name, bytes) in game_files() {
        assert!(files.add(name, bytes), "{name} is a data file");
    }
    files
}

#[wasm_bindgen_test]
fn loose_files_are_kept_by_name_and_decoded_in_pairs() {
    let mut files = loose();
    assert_eq!(files.count(), 5);
    assert!(!files.add("readme.txt", b"hello".to_vec()), "only data files are kept");
    assert_eq!(files.count(), 5);

    let names: Vec<String> = (0..files.count()).map(|index| files.name(index).unwrap()).collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert_eq!(names[0], "BasicData/CommonEvent.dat");

    for (index, name) in names.iter().enumerate() {
        let (_, original) = game_files()
            .into_iter()
            .find(|(candidate, _)| candidate == name)
            .unwrap();
        assert_eq!(files.raw(index).unwrap(), original, "{name}");
        assert_eq!(files.file_type(index).unwrap(), classify_name(name).unwrap(), "{name}");
    }

    let at = |name: &str| names.iter().position(|candidate| candidate == name).unwrap();

    // Everything a map, the common events or a database is parses; a lone `.project` does not.
    assert!(files.parse(at("MapData/000.mps")).unwrap().is_object());
    assert!(files.parse(at("BasicData/CommonEvent.dat")).unwrap().is_object());
    assert_eq!(code_of(files.parse(at("BasicData/DataBase.project"))), "OutOfRange");

    let database = a_database();
    let direct = parse_database(&database.dump_dat(false), &database.dump_project()).unwrap();
    assert_eq!(json(&files.parse(at("BasicData/DataBase.dat")).unwrap()), json(&direct));

    // Decoding keeps what the decoded handle knows.
    let decoded = files.decode(at("MapData/000.mps")).unwrap();
    assert_eq!(decoded.steps(), ["wolf2"]);
    let project = files.decode(at("BasicData/DataBase.project")).unwrap();
    assert_eq!(project.file_type_js(), FileType::Project);

    assert_eq!(code_of(files.name(99)), "OutOfRange");
    assert_eq!(code_of(files.raw(99)), "OutOfRange");
    assert_eq!(code_of(files.file_type(99)), "OutOfRange");
    assert_eq!(code_of(files.decode(99)), "OutOfRange");
    assert_eq!(code_of(files.parse(99)), "OutOfRange");

    // Re-adding a loose file (even with differing slash/case) replaces it instead of duplicating.
    let updated = a_map(true).dump();
    assert!(files.add("mapdata\\000.MPS", updated.clone()));
    assert_eq!(files.count(), 5);
    let updated_at = (0..files.count())
        .find(|&i| files.name(i).unwrap().eq_ignore_ascii_case("MapData/000.mps"))
        .unwrap();
    assert_eq!(files.raw(updated_at).unwrap(), updated);
}

#[wasm_bindgen_test]
fn the_files_of_an_archive_are_gathered_the_same_way() {
    let archive = Archive::new(packed_game(), None).unwrap();
    let mut files = DataFiles::new();
    assert_eq!(files.add_archive(&archive, None).unwrap(), 5);

    let from_disk = loose();
    for index in 0..files.count() {
        assert_eq!(files.name(index).unwrap(), from_disk.name(index).unwrap());
        assert_eq!(files.raw(index).unwrap(), from_disk.raw(index).unwrap());
    }

    // Files from another place join the same ordered list, and replacements keep count/order.
    assert!(files.add("MapData/002.mps", a_map(false).dump()));
    assert_eq!(files.count(), 6);
    assert_eq!(files.name(files.count() - 1).unwrap(), "MapData/002.mps");
    assert!(files.add("MapData/002.mps", vec![9]));
    assert_eq!(files.count(), 6);
    assert_eq!(files.raw(files.count() - 1).unwrap(), [9]);
    assert!(files.add("MapData/002.MPS", vec![10]));
    assert_eq!(files.count(), 6);
    assert!(files.name(files.count() - 2).unwrap() < files.name(files.count() - 1).unwrap());

    // An archive with no data files adds none.
    let mut builder = fenriir_wasm::Builder::new(fenriir_wasm::Generation::V8);
    builder.insert(b"Pictures/hero.png", vec![1, 2, 3]).expect("inserting");
    builder.set_key(b"x");
    let other = Archive::with_key(builder.finish().unwrap(), b"x").unwrap();
    assert_eq!(files.add_archive(&other, None).unwrap(), 0);
}

#[wasm_bindgen_test]
fn a_dictionary_is_harvested_from_every_script_of_the_game() {
    let script = a_map_with(
        false,
        vec![
            set_string(5, b"abc"),
            set_string(5, b"def"),
            set_variable(3, 77),
            set_wolfx_key(b"folder", b"key1"),
        ],
    );

    let mut files = loose();
    assert!(files.add("MapData/002.mps", script.dump()));

    let counts = files.wolfx_dictionary().unwrap().counts();
    assert_eq!(
        number(&get(&counts, "keys")),
        2.0,
        "the empty key, and the one a script sets"
    );
    assert_eq!(number(&get(&counts, "stringVariables")), 1.0);
    assert_eq!(number(&get(&counts, "stringValues")), 2.0);
    assert_eq!(number(&get(&counts, "intVariables")), 1.0);
    assert_eq!(number(&get(&counts, "intValues")), 1.0);

    // Adding the files one by one makes the same dictionary - the common events and the other maps
    // set nothing, and a database is not a script.
    let mut dictionary = fenriir_wasm::Dictionary::new();
    let mut every_file = game_files();
    every_file.push(("MapData/002.mps", script.dump()));
    for (name, bytes) in every_file {
        let file_type = classify_name(name).unwrap();
        dictionary
            .add_file(&Decoded::new(&bytes, file_type, None).unwrap())
            .unwrap();
    }
    assert_eq!(
        json(&dictionary.to_object().unwrap()),
        json(&files.wolfx_dictionary().unwrap().to_object().unwrap())
    );
}
