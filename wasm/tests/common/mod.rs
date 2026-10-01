//! Models and helpers shared by the wasm tests: small, hand-built, and needing no game.
#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    reason = "Fixtures use bounded values, intentional wire bytes and descriptive format names."
)]
#![allow(dead_code)]

use fenriir::{
    crypt::datadecrypt::v2_0,
    dxa::{builder::Builder, detect::key_for, header::Generation},
    rpg::{
        bytes::Bytes,
        command::{Command, CommandKind},
        common_events::{CommonEvent, CommonEvents, EventTail},
        database::{Database, Field, Row, Type},
        map::{Event, Map, Page},
    },
};
use js_sys::{Array, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};

// -------------------------------------------------------------------------------- JS helpers

/// A property of a JS object.
pub fn get(object: &JsValue, name: &str) -> JsValue {
    Reflect::get(object, &JsValue::from_str(name)).expect("a readable property")
}

/// A property of a JS object, set.
pub fn set(object: &JsValue, name: &str, value: &JsValue) {
    Reflect::set(object, &JsValue::from_str(name), value).expect("a writable property");
}

/// An element of a JS array.
pub fn at(array: &JsValue, index: u32) -> JsValue {
    array.unchecked_ref::<Array>().get(index)
}

pub fn len(array: &JsValue) -> u32 {
    array.unchecked_ref::<Array>().length()
}

pub fn text(value: &JsValue) -> String {
    value.as_string().expect("a string")
}

pub fn number(value: &JsValue) -> f64 {
    value.as_f64().expect("a number")
}

pub fn uint8(value: &JsValue) -> Vec<u8> {
    value.clone().dyn_into::<Uint8Array>().expect("a Uint8Array").to_vec()
}

/// A JS array of `Uint8Array`s.
pub fn keys(keys: &[&[u8]]) -> Array {
    keys.iter().map(|key| JsValue::from(Uint8Array::from(*key))).collect()
}

/// What a failed call throws, as the code the caller would branch on.
pub fn code_of<T, E: Into<JsValue>>(result: Result<T, E>) -> String {
    match result {
        Ok(_) => panic!("expected a failure"),
        Err(error) => {
            let error: JsValue = error.into();
            assert_eq!(text(&get(&error, "name")), "FenriirError");
            assert!(!text(&get(&error, "message")).is_empty());
            text(&get(&error, "code"))
        }
    }
}

// ----------------------------------------------------------------------------------- vectors

pub fn bytes(text: &[u8]) -> Bytes<'static> {
    Bytes::from(text.to_vec())
}

/// The deterministic filler the vector harness uses.
pub fn fill(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (s >> 16) as u8
        })
        .collect()
}

/// Split a fixture of `u32 raw_len, u32 pressed_len, raw, pressed` records.
pub fn codec_records(fixture: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < fixture.len() {
        let raw_len = u32::from_le_bytes(fixture[at..at + 4].try_into().unwrap()) as usize;
        let pressed_len = u32::from_le_bytes(fixture[at + 4..at + 8].try_into().unwrap()) as usize;
        at += 8;
        out.push((
            &fixture[at..at + raw_len],
            &fixture[at + raw_len..at + raw_len + pressed_len],
        ));
        at += raw_len + pressed_len;
    }
    out
}

/// Split a fixture of `u8 length, bytes` records.
pub fn records(bytes: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let len = bytes[at] as usize;
        out.push(&bytes[at + 1..at + 1 + len]);
        at += 1 + len;
    }
    out
}

pub fn u32s(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&chunk| u32::from_le_bytes(chunk))
        .collect()
}

// ------------------------------------------------------------------------------------ models

/// A 3x2 map with one event of one page holding the given commands.
pub fn a_map_with(legacy: bool, commands: Vec<Command<'static>>) -> Map<'static> {
    let tiles: Vec<u8> = (0..3u32 * 2 * 3).flat_map(|tile| (tile * 11).to_le_bytes()).collect();

    Map {
        is_utf8: false,
        legacy,
        version: 0x64,
        unknown2: 0x65,
        unknown3: bytes(b"none"),
        tileset_id: 2,
        width: 3,
        height: 2,
        unknown4: None,
        layers: 3,
        tiles: Bytes::from(tiles),
        events: vec![Event {
            id: 7,
            name: bytes(b"EV007"),
            x: 1,
            y: 0,
            pages: vec![Page {
                unknown1: 0,
                graphic_name: bytes(b"hero.png"),
                graphic_direction: 2,
                graphic_frame: 1,
                graphic_opacity: 255,
                graphic_render_mode: 0,
                conditions: Bytes::from(vec![0u8; 37]),
                movement: Bytes::from(vec![0u8; 4]),
                flags: 0,
                route_flags: 0,
                route: Vec::new(),
                commands,
                features: 0,
                shadow_graphic_num: 0,
                collision_width: 1,
                collision_height: 1,
                page_transfer: None,
            }],
        }],
    }
}

pub fn a_map(legacy: bool) -> Map<'static> {
    a_map_with(legacy, Vec::new())
}

fn a_command(kind: CommandKind, args: Vec<u32>, strings: &[&[u8]]) -> Command<'static> {
    Command {
        kind,
        args,
        string_args: strings.iter().map(|text| bytes(text)).collect(),
        indent: 0,
        move_route: None,
        terminator: 0,
        v35_unknown: Bytes::default(),
    }
}

/// A message command showing `text`.
pub fn a_message(text: &[u8]) -> Command<'static> {
    a_command(CommandKind::Message, vec![0], &[text])
}

/// A command assigning `value` to string variable `id`.
pub fn set_string(id: u32, value: &[u8]) -> Command<'static> {
    a_command(CommandKind::SetString, vec![id], &[value])
}

/// A command assigning `value` to numeric variable `id`.
pub fn set_variable(id: u32, value: u32) -> Command<'static> {
    a_command(CommandKind::SetVariable, vec![id, value], &[])
}

/// A Wolf Pro command setting the `.wolfx` key of a folder.
pub fn set_wolfx_key(folder: &[u8], key: &[u8]) -> Command<'static> {
    a_command(CommandKind::ProFeature, vec![7], &[folder, key])
}

fn a_common_event(id: u32, tail: EventTail<'static>) -> CommonEvent<'static> {
    CommonEvent {
        id,
        unknown1: 0,
        unknown2: Bytes::from(vec![0u8; 7]),
        name: bytes(b"event"),
        commands: Vec::new(),
        unknown11: Bytes::default(),
        description: bytes(b"desc"),
        unknown3: Vec::new(),
        unknown4: Bytes::default(),
        unknown5: Vec::new(),
        unknown6: Vec::new(),
        tail,
    }
}

/// A pre-magic `CommonEvent.dat` with one event of each tail shape.
pub fn some_common_events() -> CommonEvents<'static> {
    let mut block = Vec::new();
    block.extend_from_slice(&5u32.to_le_bytes());
    block.extend_from_slice(&[0; 20]);
    block.push(0x90);
    block.extend_from_slice(&0u32.to_le_bytes());

    CommonEvents {
        is_utf8: false,
        legacy: true,
        version: 0x8F,
        events: vec![
            a_common_event(0, EventTail::Legacy { unknown7: vec![0; 5] }),
            a_common_event(
                1,
                EventTail::Modern {
                    unknown7: Bytes::from(block),
                    unknown8: Box::new(core::array::from_fn(|_| Bytes::default())),
                    unknown9: Bytes::default(),
                    extra: None,
                },
            ),
        ],
        terminator: 0x8F,
    }
}

/// A database whose `.project` lists two more row names than its `.dat` holds rows.
pub fn a_database() -> Database<'static> {
    let field = |name: &[u8], kind: u8, index_info: u32| Field {
        name: bytes(name),
        kind,
        unknown1: Bytes::default(),
        string_args: Vec::new(),
        args: Vec::new(),
        default_value: 0,
        index_info,
    };
    let row = |name: &[u8], int: u32, text: &[u8]| Row {
        name: bytes(name),
        int_values: vec![int],
        string_values: vec![bytes(text)],
    };

    Database {
        is_utf8: false,
        version: 0xC4,
        types: vec![Type {
            name: bytes(b"items"),
            description: bytes(b"things"),
            fields: vec![field(b"price", 0, 0x03E8), field(b"label", 1, 0x07D0)],
            rows: vec![row(b"a", 10, b"x"), row(b"b", 20, b"y")],
            trailing_row_names: vec![bytes(b"stale1"), bytes(b"stale2")],
            extra_index_info: vec![],
            field_type_list_size: 100,
            unknown1: 0,
            unknown2: None,
            fields_size: 2,
        }],
    }
}

// ------------------------------------------------------------------------------- wrapping

/// A Wolf 2.x crypt header in front of an encrypted payload: seeds from header bytes 0, 3 and 9.
pub fn wolf2_encrypt(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut body = payload.to_vec();
    v2_0::encrypt(&mut body, [header[0], header[3], header[9]]);

    let mut raw = header.to_vec();
    raw.extend_from_slice(&body);
    raw
}

/// A 20-byte map crypt header whose byte 1 is the Wolf Pro marker without it being Pro.
pub const PRO_LOOKALIKE_MAP_HEADER: [u8; 20] = [
    0x9A, 0x50, 0x42, 0x77, 0x05, 0x28, 0x00, 0x31, 0x00, 0xD3, 0x30, 0x56, 0x71, 0x6B, 0x02, 0x3D, 0x1F, 0x44, 0x24,
    0x51,
];

/// The same for common events, whose header is 10 bytes.
pub const PRO_LOOKALIKE_EVENTS_HEADER: [u8; 10] = [0xF9, 0x50, 0x19, 0x79, 0x5A, 0x4B, 0x00, 0x75, 0x00, 0xE1];

// ------------------------------------------------------------------------------- archives

/// Files of sizes around the boundaries the whole-archive ciphers work in, compressible and not.
pub fn archive_files() -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    for len in [0, 1, 15, 16, 17, 63, 64, 65, 1000, 4097] {
        files.push((format!("noise/{len}.bin"), fill(len, 0x1234_5678 + len as u32)));
    }
    files.push((
        "text/repeat.txt".to_owned(),
        b"WOLF RPG Editor data block; ".repeat(900),
    ));
    files
}

/// A v8 archive of [`archive_files`] at a Wolf crypt version, keyed with its built-in key.
pub fn wolf_archive(crypt_version: u16) -> Vec<u8> {
    let key = key_for(crypt_version).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(crypt_version);
    for (path, data) in archive_files() {
        builder.insert(path.as_bytes(), data).expect("inserting");
    }
    builder.finish().expect("building")
}

// ------------------------------------------------------------------------------ game files

/// The files of a small pre-3.x game: an encrypted map, a plain map, encrypted common events and a
/// database pair.
pub fn game_files() -> Vec<(&'static str, Vec<u8>)> {
    let database = a_database();
    vec![
        (
            "MapData/000.mps",
            wolf2_encrypt(&PRO_LOOKALIKE_MAP_HEADER, &a_map(true).dump()),
        ),
        ("MapData/001.mps", a_map(false).dump()),
        (
            "BasicData/CommonEvent.dat",
            wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &some_common_events().dump()),
        ),
        ("BasicData/DataBase.dat", database.dump_dat(false)),
        ("BasicData/DataBase.project", database.dump_project()),
    ]
}

/// [`game_files`] packed into a `Data.wolf`.
pub fn packed_game() -> Vec<u8> {
    let key = key_for(0x14B).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x14B);
    for (path, data) in game_files() {
        builder.insert(path.as_bytes(), data).expect("inserting");
    }
    builder.finish().expect("building")
}
