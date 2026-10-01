//! Serialising the data model.
//!
//! The interesting case is text: a byte run that is valid UTF-8 serialises as a string, and
//! anything else as a list of numbers, so a Wolf 3.x game gives readable output and a Shift-JIS
//! one still keeps its bytes exactly. See `rpg::serde_impl`.
#![cfg(all(feature = "std", feature = "serde"))]

use fenriir::rpg::{
    coder::{Cursor, Decoded, FileType},
    command::{Command, CommandKind},
    map::Map,
};

/// A minimal map: the 20-byte magic, a v2.x version, no tiles and no events.
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn tiny_map() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x4F, 0x4C, 0x46, 0x4D, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ]);
    out.extend_from_slice(&0x64u32.to_le_bytes()); // version, below the packed threshold
    out.push(0); // unknown2

    let name = b"map\0";
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name);

    out.extend_from_slice(&1u32.to_le_bytes()); // tileset
    out.extend_from_slice(&0u32.to_le_bytes()); // width
    out.extend_from_slice(&0u32.to_le_bytes()); // height
    out.extend_from_slice(&0u32.to_le_bytes()); // event count
    out.push(0x66); // terminator
    out
}

#[test]
fn a_map_serialises_to_json() {
    let bytes = tiny_map();
    let decoded = Decoded::load(&bytes, FileType::Map, None).unwrap();
    let map = Map::parse(&mut decoded.cursor()).unwrap();

    let json = serde_json::to_value(&map).unwrap();

    assert_eq!(json["version"], 0x64);
    assert_eq!(json["tileset_id"], 1);
    // Valid UTF-8 comes out as a string rather than a list of numbers.
    assert_eq!(json["unknown3"], "map");
    assert_eq!(json["events"].as_array().unwrap().len(), 0);
}

#[test]
fn a_map_serialises_to_yaml() {
    let bytes = tiny_map();
    let decoded = Decoded::load(&bytes, FileType::Map, None).unwrap();
    let map = Map::parse(&mut decoded.cursor()).unwrap();

    let yaml = yaml_serde::to_string(&map).unwrap();
    assert!(yaml.contains("tileset_id: 1"), "{yaml}");
    assert!(yaml.contains("unknown3: map"), "{yaml}");
}

/// Build one command: `Message` with a single string argument.
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn message_command(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(1); // arg count, which includes the code itself
    out.extend_from_slice(&101u32.to_le_bytes());
    out.push(0); // indent
    out.push(1); // one string argument
    out.extend_from_slice(&((text.len() + 1) as u32).to_le_bytes());
    out.extend_from_slice(text);
    out.push(0);
    out.push(0x00); // terminator
    out
}

#[test]
fn a_command_kind_serialises_as_code_and_name() {
    let bytes = message_command(b"hello");
    let mut cursor = Cursor::new(&bytes, true);
    let command = Command::parse(&mut cursor, false).unwrap();

    assert_eq!(command.kind, CommandKind::Message);

    let json = serde_json::to_value(&command).unwrap();
    assert_eq!(json["kind"]["code"], 101);
    assert_eq!(json["kind"]["name"], "Message");
    assert_eq!(json["string_args"][0], "hello");
}

#[test]
fn non_utf8_text_survives_as_numbers() {
    // 0x82 0xA0 is Shift-JIS "a"; it is not valid UTF-8.
    let bytes = message_command(&[0x82, 0xA0]);
    let mut cursor = Cursor::new(&bytes, false);
    let command = Command::parse(&mut cursor, false).unwrap();

    let json = serde_json::to_value(&command).unwrap();
    assert_eq!(json["string_args"][0], serde_json::json!([0x82, 0xA0]));
}

#[test]
fn a_command_survives_a_json_round_trip() {
    let bytes = message_command(b"hello");
    let command = Command::parse(&mut Cursor::new(&bytes, true), false).unwrap();

    let json = serde_json::to_string(&command).unwrap();
    let back: Command<'_> = serde_json::from_str(&json).unwrap();

    assert_eq!(back, command);
}

#[test]
fn non_utf8_text_survives_a_json_round_trip() {
    // The list-of-numbers form has to read back as the same bytes, or a Shift-JIS game would
    // lose its text the moment it went through JSON.
    let bytes = message_command(&[0x82, 0xA0]);
    let command = Command::parse(&mut Cursor::new(&bytes, false), false).unwrap();

    let json = serde_json::to_string(&command).unwrap();
    let back: Command<'_> = serde_json::from_str(&json).unwrap();

    assert_eq!(back.string_args[0].as_slice(), &[0x82, 0xA0]);
    assert_eq!(back, command);
}

#[test]
fn a_map_round_trips_through_json_and_back_to_bytes() {
    let bytes = tiny_map();
    let decoded = Decoded::load(&bytes, FileType::Map, None).unwrap();
    let map = Map::parse(&mut decoded.cursor()).unwrap();

    // Through JSON and back, then written out: the bytes have to be the ones we started with.
    let json = serde_json::to_string(&map).unwrap();
    let back: Map<'_> = serde_json::from_str(&json).unwrap();

    assert_eq!(back, map);
    assert_eq!(back.dump(), decoded.bytes(), "after a JSON round trip");
}

#[test]
fn command_info_derived_fields_respect_camel_case_flag() {
    use fenriir::rpg::command::{CommandInfo, CommandKind};

    let cmds = [Command {
        kind: CommandKind::SetString,
        args: vec![5],
        string_args: vec![fenriir::rpg::bytes::Bytes::borrowed(b"val")],
        indent: 0,
        move_route: None,
        terminator: 0,
        v35_unknown: fenriir::rpg::bytes::Bytes::default(),
    }];
    let snake: Vec<_> = CommandInfo::list(&cmds, 0, None, false).collect();
    let derived_snake = serde_json::to_value(&snake[0]).unwrap();
    assert_eq!(derived_snake["set_string"]["id"], 5);
    let camel: Vec<_> = CommandInfo::list(&cmds, 0, None, true).collect();
    let derived_camel = serde_json::to_value(&camel[0]).unwrap();
    assert_eq!(derived_camel["setString"]["id"], 5);
}

#[test]
fn picture_kind_serializes_variants_and_other_code() {
    use fenriir::rpg::command::PictureKind;

    for (pk, expected) in [
        (PictureKind::File, "\"File\""),
        (PictureKind::FileString, "\"FileString\""),
        (PictureKind::Text, "\"Text\""),
        (PictureKind::WindowFile, "\"WindowFile\""),
        (PictureKind::WindowString, "\"WindowString\""),
        (PictureKind::Other(6), "6"),
    ] {
        assert_eq!(serde_json::to_string(&pk).unwrap(), expected);
    }
}

#[test]
fn command_kind_deserialize_rejects_invalid_and_ignores_extra_fields() {
    use fenriir::rpg::command::CommandKind;

    assert!(serde_json::from_str::<CommandKind>("9999999999999").is_err());
    assert!(serde_json::from_str::<CommandKind>("-1").is_err());
    assert!(serde_json::from_str::<CommandKind>("{\"other\": 1}").is_err());
    assert_eq!(
        serde_json::from_str::<CommandKind>("{\"extra\": 2, \"code\": 101}").unwrap(),
        CommandKind::Message
    );
}
