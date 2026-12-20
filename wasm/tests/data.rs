#![cfg(target_arch = "wasm32")]

mod common;

use common::*;
use fenriir::rpg::{database::Database, map};
use fenriir_wasm::{
    Decoded, FileType, command_kind_name, decode, dump, dump_database_dat, dump_database_project, magic, parse,
    parse_database, project_key,
};
use fenriir_wasm::{dump_save, parse_save, save_payload};
use js_sys::{JSON, Object};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

fn json(value: &JsValue) -> String {
    String::from(JSON::stringify(value).expect("serialisable"))
}

/// An options object with these flags.
#[allow(clippy::unnecessary_wraps)]
fn options(flags: &[(&str, bool)]) -> Option<fenriir_wasm::DumpOptionsParam> {
    let object = Object::new();
    for (name, value) in flags {
        set(&object, name, &JsValue::from_bool(*value));
    }
    Some(JsValue::from(object).unchecked_into())
}

/// An old map under a Wolf 2.x crypt header whose second byte is the Wolf Pro marker without being
/// Pro, with the payload it hides.
fn an_old_encrypted_map() -> (Vec<u8>, Vec<u8>) {
    let payload = a_map(true).dump();
    (wolf2_encrypt(&PRO_LOOKALIKE_MAP_HEADER, &payload), payload)
}

#[wasm_bindgen_test]
fn an_old_encrypted_map_decodes_parses_edits_and_encodes_again() {
    let (raw, payload) = an_old_encrypted_map();

    let decoded = Decoded::new(&raw, FileType::Map, None).unwrap();
    assert_eq!(decoded.steps(), ["wolf2"], "a Pro-looking marker is not Wolf Pro");
    assert!(decoded.was_encrypted());
    assert!(!decoded.is_utf8());
    assert_eq!(decoded.file_type_js(), FileType::Map);
    assert_eq!(decoded.payload(), payload);
    assert!(decoded.prefix().is_empty());

    // Untouched, it comes back to the byte.
    let map = decoded.parse().unwrap();
    let written = dump(map.clone(), FileType::Map, options(&[("wasEncrypted", true)])).unwrap();
    assert_eq!(written, payload);
    assert_eq!(decoded.encode(Some(written)).unwrap(), raw);
    assert_eq!(decoded.encode(None).unwrap(), raw);

    // Edited, the change survives the trip through the encryption.
    set(&at(&get(&map, "events"), 0), "name", &JsValue::from_str("renamed"));
    let edited = decoded.encode(Some(dump(map, FileType::Map, None).unwrap())).unwrap();
    assert_ne!(edited, raw);

    let again = Decoded::new(&edited, FileType::Map, None).unwrap();
    assert_eq!(
        text(&get(&at(&get(&again.parse().unwrap(), "events"), 0), "name")),
        "renamed"
    );
    assert!(parse(&edited, FileType::Map).unwrap().is_object());
    assert_eq!(decode(&edited, FileType::Map, None).unwrap(), again.payload());
}

#[wasm_bindgen_test]
fn a_plain_map_has_nothing_to_undo() {
    let raw = a_map(false).dump();
    let decoded = Decoded::new(&raw, FileType::Map, None).unwrap();

    assert!(decoded.steps().is_empty());
    assert!(!decoded.was_encrypted());
    assert!(decoded.prefix().is_empty());
    assert_eq!(decoded.proj_key_js(), None);
    assert_eq!(decoded.encode(None).unwrap(), raw);
    assert_eq!(
        dump(parse(&raw, FileType::Map).unwrap(), FileType::Map, None).unwrap(),
        raw
    );
}

#[wasm_bindgen_test]
fn pre_magic_common_events_round_trip() {
    let payload = some_common_events().dump();
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &payload);

    let decoded = Decoded::new(&raw, FileType::CommonEvent, None).unwrap();
    assert_eq!(decoded.steps(), ["wolf2"]);

    let events = decoded.parse().unwrap();
    assert_eq!(len(&get(&events, "events")), 2);

    let written = dump(events, FileType::CommonEvent, options(&[("wasEncrypted", true)])).unwrap();
    assert_eq!(written, payload);
    assert_eq!(decoded.encode(Some(written)).unwrap(), raw);
}

#[wasm_bindgen_test]
fn a_database_is_parsed_from_both_halves_and_dumped_back_into_both() {
    let database = a_database();
    let (dat, project) = (database.dump_dat(false), database.dump_project());

    let object = parse_database(&dat, &project).unwrap();
    assert_eq!(len(&get(&at(&get(&object, "types"), 0), "rows")), 2);

    // The two halves are what they were - including the row names the `.dat` truncates away.
    assert_eq!(dump_database_dat(object.clone(), None).unwrap(), dat);
    assert_eq!(dump_database_project(object.clone(), None).unwrap(), project);

    // The same thing from the decoded halves.
    let dat_decoded = Decoded::new(&dat, FileType::DataBase, None).unwrap();
    let project_decoded = Decoded::new(&project, FileType::Project, dat_decoded.proj_key_js().map(f64::from)).unwrap();
    assert_eq!(
        json(&Decoded::parse_database(&dat_decoded, &project_decoded).unwrap()),
        json(&object)
    );

    // Edited, the value lands in the `.dat` and the row's name in the `.project`.
    let row = at(&get(&at(&get(&object, "types"), 0), "rows"), 0);
    set(&row, "name", &JsValue::from_str("edited"));
    set(&get(&row, "int_values"), "0", &JsValue::from(99));
    let (edited_dat, edited_project) = (
        dump_database_dat(object.clone(), None).unwrap(),
        dump_database_project(object, None).unwrap(),
    );
    let reparsed = Database::parse(
        &mut fenriir::rpg::coder::Cursor::new(&edited_dat, false),
        &mut fenriir::rpg::coder::Cursor::new(&edited_project, false),
        false,
    )
    .unwrap();
    assert_eq!(reparsed.types[0].rows[0].name.as_slice(), b"edited");
    assert_eq!(reparsed.types[0].rows[0].int_values, [99]);

    assert_eq!(project_key(&dat).unwrap(), None);
    assert_eq!(decode(&dat, FileType::DataBase, None).unwrap(), dat);
}

#[wasm_bindgen_test]
fn what_cannot_be_parsed_alone_or_at_all_is_refused() {
    let database = a_database();
    let dat = database.dump_dat(false);

    for file_type in [FileType::DataBase, FileType::Project, FileType::TileSetData] {
        assert_eq!(code_of(parse(&dat, file_type)), "OutOfRange");
        assert_eq!(code_of(dump(JsValue::NULL, file_type, None)), "OutOfRange");
    }
    assert_eq!(
        code_of(Decoded::new(&dat, FileType::DataBase, None).unwrap().parse()),
        "OutOfRange"
    );
    assert_eq!(
        code_of(Decoded::new(&dat, FileType::DataBase, None).unwrap().commands()),
        "OutOfRange"
    );
    let dec_dat = Decoded::new(&dat, FileType::DataBase, None).unwrap();
    let dec_proj = Decoded::new(&database.dump_project(), FileType::Project, None).unwrap();
    let dec_map = Decoded::new(&a_map(false).dump(), FileType::Map, None).unwrap();
    assert_eq!(code_of(Decoded::parse_database(&dec_dat, &dec_dat)), "OutOfRange");
    assert_eq!(code_of(Decoded::parse_database(&dec_map, &dec_proj)), "OutOfRange");

    // Garbage is a data-file error, and an object of the wrong shape a model error.
    assert!(code_of(parse(b"this is not a map at all", FileType::Map)).starts_with("Wolf"));
    assert_eq!(code_of(dump(JsValue::from_str("nope"), FileType::Map, None)), "Model");
    assert_eq!(code_of(dump_database_dat(Object::new().into(), None)), "Model");
}

#[wasm_bindgen_test]
fn the_dump_options_decide_whether_the_magic_is_written_and_whether_pro_protection_is_stripped() {
    let mut database = a_database();
    // Pro salts descriptions with control characters; those are what `fixPro35` takes back out.
    database.types[0].description = bytes(b"th\x01in\x02gs\n");
    let object = parse_database(&database.dump_dat(false), &database.dump_project()).unwrap();

    // Without the flag the magic is written; with it - the file was decrypted - it is not.
    assert_eq!(
        dump_database_dat(object.clone(), None).unwrap(),
        database.dump_dat(false)
    );
    assert_eq!(
        dump_database_dat(object.clone(), options(&[("wasEncrypted", true)])).unwrap(),
        database.dump_dat(true)
    );
    assert!(
        dump_database_dat(object.clone(), None).unwrap().len()
            > dump_database_dat(object.clone(), options(&[("wasEncrypted", true)]))
                .unwrap()
                .len()
    );

    // The protection layer is kept by default and stripped on request.
    let mut stripped = database.clone();
    stripped.fix_pro35_descriptions();
    assert_ne!(stripped, database);
    assert_eq!(
        dump_database_dat(object.clone(), options(&[("fixPro35", true)])).unwrap(),
        stripped.dump_dat(false)
    );
    assert_eq!(
        dump_database_project(object.clone(), options(&[("fixPro35", true)])).unwrap(),
        stripped.dump_project()
    );
    assert_eq!(dump_database_project(object, None).unwrap(), database.dump_project());

    // And the same for common events.
    let mut events = some_common_events();
    events.events[0].description = bytes(b"d\x01e\x02sc");
    let wanted = {
        let mut stripped = events.clone();
        stripped.fix_pro35_descriptions();
        stripped.dump()
    };
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &events.dump());
    let object = parse(&raw, FileType::CommonEvent).unwrap();
    assert_eq!(
        dump(object.clone(), FileType::CommonEvent, None).unwrap(),
        events.dump()
    );
    assert_eq!(
        dump(object, FileType::CommonEvent, options(&[("fixPro35", true)])).unwrap(),
        wanted
    );
}

#[wasm_bindgen_test]
fn a_misspelt_or_ill_typed_option_is_an_error_and_not_a_quiet_default() {
    let object = parse(&a_map(false).dump(), FileType::Map).unwrap();

    assert_eq!(
        code_of(dump(object.clone(), FileType::Map, options(&[("wasEncripted", true)]))),
        "Model"
    );
    assert_eq!(
        code_of(dump(
            object.clone(),
            FileType::Map,
            Some(JsValue::from(3).unchecked_into())
        )),
        "Model"
    );

    // Nothing at all is the defaults.
    assert!(dump(object.clone(), FileType::Map, None).is_ok());
    assert!(dump(object.clone(), FileType::Map, Some(JsValue::UNDEFINED.unchecked_into())).is_ok());
    assert!(dump(object, FileType::Map, Some(JsValue::NULL.unchecked_into())).is_ok());
}

#[wasm_bindgen_test]
fn commands_are_described_with_everything_the_helpers_know() {
    let map = a_map_with(
        false,
        vec![
            a_message(b"hello"),
            set_string(5, b"abc"),
            set_variable(3, 77),
            set_wolfx_key(b"folder", b"key1"),
        ],
    );
    let decoded = Decoded::new(&map.dump(), FileType::Map, None).unwrap();
    let commands = decoded.commands().unwrap();
    assert_eq!(len(&commands), 4);

    let message = at(&commands, 0);
    assert_eq!(number(&get(&message, "event")), 7.0);
    assert_eq!(number(&get(&message, "page")), 0.0);
    assert_eq!(number(&get(&message, "command")), 0.0);
    assert_eq!(
        text(&get(&message, "kind")),
        command_kind_name(number(&get(&message, "code")) as u32)
    );
    assert_eq!(text(&at(&get(&message, "displayedText"), 0)), "hello");
    assert!(get(&message, "setString").is_undefined());

    let string = get(&at(&commands, 1), "setString");
    assert_eq!(
        (number(&get(&string, "id")), text(&get(&string, "value"))),
        (5.0, "abc".to_owned())
    );

    let variable = get(&at(&commands, 2), "setVariable");
    assert_eq!(
        (number(&get(&variable, "id")), number(&get(&variable, "value"))),
        (3.0, 77.0)
    );

    let wolfx = at(&commands, 3);
    assert_eq!(text(&get(&wolfx, "proFeature")), "SetWolfxKey");
    assert_eq!(text(&get(&get(&wolfx, "wolfxKey"), "folder")), "folder");
    assert_eq!(text(&get(&get(&wolfx, "wolfxKey"), "key")), "key1");

    // Common events have no page.
    let wrapped = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &some_common_events().dump());
    let events = Decoded::new(&wrapped, FileType::CommonEvent, None).unwrap();
    assert_eq!(len(&events.commands().unwrap()), 0);

    assert_eq!(command_kind_name(0xFFFF_FFF0), "Other");
}

#[wasm_bindgen_test]
fn magics_are_the_ones_the_library_checks_for() {
    assert_eq!(magic(FileType::Map, false).unwrap(), map::MAGIC.bytes);

    let utf8 = magic(FileType::Map, true).unwrap();
    let plain = magic(FileType::Map, false).unwrap();
    assert_eq!(utf8.len(), plain.len());
    let differing: Vec<usize> = (0..plain.len()).filter(|i| plain[*i] != utf8[*i]).collect();
    assert_eq!(differing, [map::MAGIC.utf8_index]);
    assert_eq!(utf8[map::MAGIC.utf8_index], 0x55);

    for file_type in [FileType::GameDat, FileType::CommonEvent, FileType::DataBase] {
        assert!(!magic(file_type, false).unwrap().is_empty());
    }
    assert_eq!(code_of(magic(FileType::Project, false)), "OutOfRange");
    assert_eq!(code_of(magic(FileType::TileSetData, true)), "OutOfRange");
}

#[wasm_bindgen_test]
fn a_payload_with_the_magic_decryption_consumed_is_refused() {
    let (raw, _) = an_old_encrypted_map();
    let decoded = Decoded::new(&raw, FileType::Map, None).unwrap();

    // A dump made as though the file were plain carries a magic the encrypted file has no room for.
    assert_eq!(code_of(decoded.encode(Some(a_map(false).dump()))), "InvalidArgument");
}

#[wasm_bindgen_test]
fn a_project_key_outside_sixteen_bits_is_refused_not_wrapped() {
    let (raw, _) = an_old_encrypted_map();

    assert_eq!(
        code_of(Decoded::new(&raw, FileType::Map, Some(70_000.0))),
        "InvalidArgument"
    );
    assert_eq!(
        code_of(decode(&raw, FileType::Map, Some(f64::from(u32::MAX)))),
        "InvalidArgument"
    );
    assert!(Decoded::new(&raw, FileType::Map, Some(65_535.0)).is_ok());
}

#[wasm_bindgen_test]
fn a_save_round_trips_through_its_object() {
    let raw = include_bytes!("../../fuzz/seeds/SaveData01.sav");
    let save = parse_save(raw).expect("parsing the save");
    assert_eq!(dump_save(save).expect("dumping the save"), raw);
    assert!(!save_payload(raw).expect("decrypting the save").is_empty());
}
