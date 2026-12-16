use super::*;

/// Shift-JIS, the code page of every name below that is not UTF-8.
const SJIS: u32 = 932;

#[test]
fn safe_join_refuses_names_that_escape_the_output_directory() {
    let base = Path::new("out");

    for name in [
        "..", "a/../b", "a\\..\\b", "..\\a", "/..", "C:/x", "a/c:", "", "/", "\\", ".", "./.",
    ] {
        assert!(
            matches!(safe_join(base, name.as_bytes(), SJIS), Err(GameError::UnsafePath(_))),
            "{name:?}"
        );
    }
    assert!(safe_join(base, b"\x82\xa0/..", SJIS).is_err());

    for (name, joined) in [("a/b", "a/b"), ("/a", "a"), ("a\\./b", "a/b")] {
        assert_eq!(
            safe_join(base, name.as_bytes(), SJIS).unwrap(),
            base.join(joined),
            "{name:?}"
        );
    }
}

#[test]
fn names_are_decoded_from_the_code_page() {
    let join = |name: &[u8]| safe_join(Path::new("out"), name, SJIS).unwrap();
    let out = Path::new("out");

    // Two kana which a lossy conversion made identical.
    assert_eq!(join(b"\x82\xa0.png"), out.join("あ.png"));
    assert_eq!(join(b"\x82\xa2.png"), out.join("い.png"));
    // The second byte of this one is `\`.
    assert_eq!(join(b"\x95\x5c/\x95\x5c.png"), out.join("表").join("表.png"));
    // What does not decode is escaped. A lone lead byte does not swallow the separator after it.
    assert_eq!(join(b"\x95/a%"), out.join("%95").join("a%"));
    assert_eq!(join(b"\x95"), out.join("%95"));
}

#[test]
fn entry_names_are_decoded_from_the_code_page() {
    assert_eq!(entry_name(b"Map\\a.mps", SJIS), "Map/a.mps");
    // Two kana which a lossy conversion made identical.
    assert_eq!(entry_name(b"\x82\xa0.mps", SJIS), "あ.mps");
    // An archive from before code pages were declared is Shift-JIS.
    assert_eq!(entry_name(b"\x82\xa0.mps", 0), "あ.mps");
    assert_ne!(entry_name(b"\x82\xa0.mps", SJIS), entry_name(b"\x82\xa2.mps", SJIS));
    // The second byte of this one is `\`, which is not a separator.
    assert_eq!(entry_name(b"\x95\x5c/a.mps", SJIS), "表/a.mps");
}

#[test]
fn names_windows_would_turn_into_another_file_are_refused() {
    let base = Path::new("out");

    // Trailing dots and spaces are dropped, and a device name is the device whatever follows it.
    for name in [
        "a.", "a ", "dir/a..", "con", "CON.txt", "d/Nul", "prn.png", "aux .x", "com1", "LPT9.png",
    ] {
        assert!(
            matches!(safe_join(base, name.as_bytes(), SJIS), Err(GameError::UnsafePath(_))),
            "{name:?}"
        );
    }

    for name in ["console", "com0", "com10", "lpt", "a.b", ".hidden", "a b", "com1x"] {
        assert!(safe_join(base, name.as_bytes(), SJIS).is_ok(), "{name:?}");
    }
}

#[test]
fn decode_file_falls_back_to_legacy_tileset_when_siblings_are_non_pro() {
    let mut tileset_bytes = vec![0u8; 32];
    tileset_bytes[1] = 0x50;
    tileset_bytes[5] = 0x55;

    let files = vec![
        (
            "BasicData/TileSetData.dat".to_owned(),
            FileType::TileSetData,
            tileset_bytes,
        ),
        (
            "BasicData/CommonEvent.dat".to_owned(),
            FileType::CommonEvent,
            vec![0u8; 32],
        ),
    ];

    let decoded = decode_file(&files, 0).unwrap();
    assert!(!decoded.is_pro());
}

#[test]
fn read_archive_and_wolfx_dictionary_work() {
    use crate::{
        dxa::{builder::Builder, header::Generation},
        rpg::{
            common_events::CommonEvents,
            map::Map,
        },
    };

    // Game::read_archive reads a packed archive from disk and detects its key.
    let mut builder = Builder::new(Generation::V8).key(b"test-key");
    builder.insert(b"hello.txt", b"world".to_vec()).unwrap();
    let archive_bytes = builder.finish().unwrap();

    let tmp = std::env::temp_dir().join(alloc::format!("fenriir_game_test_{}.wolf", std::process::id()));
    std::fs::write(&tmp, &archive_bytes).unwrap();
    let (read_bytes, key) = Game::read_archive(&tmp, &[b"test-key"]).unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(read_bytes, archive_bytes);
    assert_eq!(key.0, b"test-key");

    // wolfx_dictionary walks decoded Map and CommonEvent entries without error.
    let map_raw = Map {
        is_utf8: true,
        legacy: false,
        version: 0x64,
        unknown2: 0,
        unknown3: crate::rpg::bytes::Bytes::default(),
        tileset_id: 0,
        width: 0,
        height: 0,
        unknown4: None,
        layers: 3,
        tiles: crate::rpg::bytes::Bytes::default(),
        events: Vec::new(),
    }
    .dump();
    let ce_raw = CommonEvents {
        is_utf8: true,
        legacy: false,
        version: 0x8F,
        events: Vec::new(),
        terminator: 0x8F,
    }
    .dump();
    let files = vec![
        DecodedFile {
            name: "MapData/Map001.mps",
            file_type: FileType::Map,
            decoded: Decoded::load(&map_raw, FileType::Map, None).unwrap(),
            raw: &map_raw,
        },
        DecodedFile {
            name: "BasicData/CommonEvent.dat",
            file_type: FileType::CommonEvent,
            decoded: Decoded::load(&ce_raw, FileType::CommonEvent, None).unwrap(),
            raw: &ce_raw,
        },
    ];
    let dict = wolfx_dictionary(&files).unwrap();
    assert_eq!(dict.keys.len(), crate::wolfx::Dictionary::new().keys.len());
}
