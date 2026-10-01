//! The writers' building blocks, checked on small models built by hand: what a `Sink` writes, a
//! `Cursor` reads back, and the quirks a file must keep to survive the trip. Whole real games go
//! through `tests/real_game.rs`.

use fenriir::rpg::{
    bytes::Bytes,
    coder::{Cursor, Sink},
    command::{Command, CommandKind, MoveRoute, RouteCommand},
};

#[test]
fn a_sink_writes_what_a_cursor_reads() {
    let mut sink = Sink::new(false);
    sink.u8(0x42);
    sink.u32(0xDEAD_BEEF);
    sink.write_str(b"hello");
    sink.write_byte_array(&[1, 2, 3]);
    sink.write_int_array(&[7, 8]);
    sink.write_string_array(&[b"a".as_slice(), b"bb".as_slice()]);

    let bytes = sink.into_vec();
    let mut cursor = Cursor::new(&bytes, false);

    assert_eq!(cursor.u8().unwrap(), 0x42);
    assert_eq!(cursor.u32().unwrap(), 0xDEAD_BEEF);
    assert_eq!(cursor.read_str().unwrap(), b"hello");
    assert_eq!(cursor.read_byte_array().unwrap(), &[1, 2, 3]);
    assert_eq!(cursor.read_int_array().unwrap(), vec![7, 8]);
    assert_eq!(
        cursor.read_string_array().unwrap(),
        vec![b"a".as_slice(), b"bb".as_slice()]
    );
    assert!(cursor.is_empty(), "everything written was read back");
}

#[test]
fn a_string_keeps_its_trailing_nul() {
    let mut sink = Sink::new(false);
    sink.write_str(b"ab");

    // Four length bytes, the text, and the NUL the length counts.
    assert_eq!(sink.as_slice(), &[3, 0, 0, 0, b'a', b'b', 0]);
}

#[test]
fn a_magic_is_written_in_the_encoding_the_file_uses() {
    let mut shift_jis = Sink::new(false);
    shift_jis.write_magic(&fenriir::rpg::game_dat::MAGIC);

    let mut utf8 = Sink::new(true);
    utf8.write_magic(&fenriir::rpg::game_dat::MAGIC);

    assert_eq!(shift_jis.as_slice(), fenriir::rpg::game_dat::MAGIC.bytes);
    assert_eq!(utf8.as_slice()[8], 0x55, "byte 8 is the UTF-8 flag");
    assert_eq!(&utf8.as_slice()[..8], &shift_jis.as_slice()[..8]);
}

#[test]
fn a_move_command_keeps_the_terminator_it_had() {
    // A Move carries a route whichever terminator it uses, so the terminator cannot be worked
    // out from the rest of the command - it has to survive the round trip on its own.
    for terminator in [0x00, 0x01] {
        let command = Command {
            kind: CommandKind::Move,
            args: vec![1, 2],
            string_args: Vec::new(),
            indent: 3,
            move_route: Some(MoveRoute {
                unknown: (&[9, 9, 9, 9, 9]).into(),
                flags: 4,
                route: vec![RouteCommand { id: 7, args: vec![11] }],
            }),
            terminator,
            v35_unknown: Bytes::default(),
        };

        let mut sink = Sink::new(false);
        command.dump(&mut sink, false);

        let bytes = sink.into_vec();
        let back = Command::parse(&mut Cursor::new(&bytes, false), false).expect("re-reading the command");

        assert_eq!(back, command, "terminator {terminator:#04x}");
    }
}

#[test]
fn a_v35_command_keeps_its_trailing_blob() {
    let command = Command {
        kind: CommandKind::Message,
        args: vec![0],
        string_args: vec![Bytes::from(b"hi".as_slice())],
        indent: 0,
        move_route: None,
        terminator: 0x00,
        v35_unknown: (&[0xAA, 0xBB]).into(),
    };

    let mut sink = Sink::new(false);
    command.dump(&mut sink, true);

    let bytes = sink.into_vec();
    let back = Command::parse(&mut Cursor::new(&bytes, false), true).expect("re-reading the command");
    assert_eq!(back, command);

    // Without the Wolf 3.5 flag the blob is neither written nor expected.
    let mut plain = Sink::new(false);
    Command {
        v35_unknown: Bytes::default(),
        ..command.clone()
    }
    .dump(&mut plain, false);
    assert_eq!(plain.into_vec().len(), bytes.len() - 3, "no length byte, no blob");
}

fn make_command(kind: CommandKind, args: Vec<u32>, strings: Vec<&'static [u8]>) -> Command<'static> {
    Command {
        kind,
        args,
        string_args: strings.into_iter().map(Bytes::borrowed).collect(),
        indent: 0,
        move_route: None,
        terminator: 0,
        v35_unknown: Bytes::default(),
    }
}

#[test]
#[allow(
    clippy::assert_is_empty,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
fn command_displayed_text_extracts_text_by_kind() {
    use fenriir::rpg::command::PictureKind;

    assert_eq!(
        make_command(CommandKind::Choices, vec![], vec![b"A", b"B"]).displayed_text(),
        vec![b"A".as_slice(), b"B".as_slice()]
    );
    assert_eq!(
        make_command(CommandKind::StringCondition, vec![], vec![b"X"]).displayed_text(),
        vec![b"X".as_slice()]
    );
    // Picture with Text bits (2 << 4)
    let text_pic = make_command(CommandKind::Picture, vec![2 << 4], vec![b"Hello"]);
    assert_eq!(text_pic.picture_kind(), Some(PictureKind::Text));
    assert_eq!(text_pic.displayed_text(), vec![b"Hello".as_slice()]);
    // Picture with File bits (0 << 4)
    let file_pic = make_command(CommandKind::Picture, vec![0], vec![b"img.png"]);
    assert_eq!(file_pic.picture_kind(), Some(PictureKind::File));
    assert!(file_pic.displayed_text().is_empty());

    assert_eq!(
        make_command(CommandKind::CommonEventByName, vec![], vec![b"ev", b"a", b"b", b"c"]).displayed_text(),
        vec![b"a".as_slice(), b"b".as_slice(), b"c".as_slice()]
    );
    assert!(
        make_command(CommandKind::SetVariable, vec![10], vec![])
            .displayed_text()
            .is_empty()
    );
    assert_eq!(
        make_command(CommandKind::SetVariable, vec![], vec![]).picture_kind(),
        None
    );
}

#[test]
fn picture_kind_from_bits_decodes_all_variants() {
    use fenriir::rpg::command::PictureKind;

    for (bits, expected) in [
        (0, PictureKind::File),
        (1, PictureKind::FileString),
        (2, PictureKind::Text),
        (3, PictureKind::WindowFile),
        (4, PictureKind::WindowString),
        (7, PictureKind::Other(7)),
    ] {
        assert_eq!(PictureKind::from_bits(bits), expected);
    }
}

#[test]
fn pro_feature_kind_from_id_decodes_all_variants() {
    use fenriir::rpg::command::ProFeatureKind;

    for (id, expected) in [
        (0, ProFeatureKind::ScreenshotJpg),
        (1, ProFeatureKind::CreateFolder),
        (2, ProFeatureKind::FileCopy),
        (3, ProFeatureKind::FileDelete),
        (4, ProFeatureKind::ScreenshotPng),
        (5, ProFeatureKind::StopProcessing),
        (6, ProFeatureKind::GameRestart),
        (7, ProFeatureKind::SetWolfxKey),
        (8, ProFeatureKind::UnsetWolfxKey),
        (9, ProFeatureKind::VibrateGamepad),
        (10, ProFeatureKind::Other(10)),
    ] {
        assert_eq!(ProFeatureKind::from_id(id), expected, "id={id}");
    }
}

#[test]
fn command_validate_rejects_bad_terminator_and_missing_move_route() {
    let bad_term = Command {
        terminator: 0x02,
        ..make_command(CommandKind::SetVariable, vec![], vec![])
    };
    assert!(bad_term.validate(false).is_err());

    let bad_move = make_command(CommandKind::Move, vec![], vec![]);
    assert!(bad_move.validate(false).is_err());
}

#[test]
fn cursor_error_paths_and_legacy_lookalike_edges() {
    use fenriir::rpg::coder::{Decoded, FileType};

    let mut c = Cursor::new(&[0, 0, 0, 0, b'a', b'b'], false);
    assert!(c.seek(100).is_err());
    // read_str with zero length
    assert!(c.read_str().is_err());
    // expect / expect_u8 mismatch
    let mut c3 = Cursor::new(&[0x11, 0x22], false);
    assert!(c3.expect(&[0x11, 0x33], "test").is_err());
    let mut c4 = Cursor::new(&[0x11], false);
    assert!(c4.expect_u8(0x22, "test").is_err());

    // Short buffers and 0-event CommonEvent with legacy lookalike
    assert!(Decoded::load(&[0u8; 4], FileType::Map, None).is_ok());
    let mut ce_zero = vec![0u8; 32];
    ce_zero[1] = 0x50;
    ce_zero[5] = 0x55;
    assert!(Decoded::load_legacy(&ce_zero, FileType::CommonEvent).is_ok());
}
