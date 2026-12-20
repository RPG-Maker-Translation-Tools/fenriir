#![cfg(feature = "std")]

use fenriir::{
    crypt::{
        customrng::RngData,
        datadecrypt::{GAME_DAT_SEEDS, v2_0, v3_3, v3_5::FileKind},
        dxarckey,
    },
    dxa::{
        Archive,
        builder::{Builder, Dir, File, Node, Options},
        detect::{self, key_for},
        header::Generation,
        huffman, lzss,
    },
    error::{DxaError, WolfError},
    game::{self, DataFiles, Game, GameError},
    pro,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Decoded, Encoding, FileType, Step},
        command::{Command, CommandKind},
        common_events::{CommonEvent, CommonEvents, EventTail},
        database::{Database, Field, Row, Type},
        encoder::DataFile,
        game_dat::GameDat,
        map::{Event, Map, Page},
        save::{CRYPT_HEADER_SIZE, Generation as SaveGeneration, LEAD_BYTE, RawSave, Save},
    },
};
use std::path::{Path, PathBuf};

#[path = "../examples/fixture_check.rs"]
#[allow(dead_code)]
mod fixture_check;

fn bytes(text: &[u8]) -> Bytes<'static> {
    Bytes::from(text.to_vec())
}

/// A 3x2 map with one event of one page, as a pre-3.x editor would have written it.
fn a_map(legacy: bool) -> Map<'static> {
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
            id: 1,
            name: bytes(b"EV001"),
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
                commands: Vec::new(),
                features: 0,
                shadow_graphic_num: 0,
                collision_width: 1,
                collision_height: 1,
                page_transfer: None,
            }],
        }],
    }
}

/// The five-entry integer list both common-event tails start with.
fn tail_list() -> Vec<u32> {
    vec![0; 5]
}

/// The fixed 29-byte block of the modern tail: that list, then `0x90` and a `u32`.
fn modern_block() -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&5u32.to_le_bytes());
    block.extend_from_slice(&[0; 20]);
    block.push(0x90);
    block.extend_from_slice(&0u32.to_le_bytes());
    block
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

/// A pre-magic `CommonEvent.dat`: one event of each tail shape, which a real game mixes.
fn some_common_events() -> CommonEvents<'static> {
    let modern = EventTail::Modern {
        unknown7: Bytes::from(modern_block()),
        unknown8: Box::new(core::array::from_fn(|_| Bytes::default())),
        unknown9: Bytes::default(),
        extra: None,
    };

    CommonEvents {
        is_utf8: false,
        legacy: true,
        version: 0x8F,
        events: vec![
            a_common_event(0, EventTail::Legacy { unknown7: tail_list() }),
            a_common_event(1, modern),
            a_common_event(2, EventTail::Legacy { unknown7: tail_list() }),
        ],
        terminator: 0x8F,
    }
}

/// A database whose `.project` lists two more row names than its `.dat` holds rows.
fn a_database() -> Database<'static> {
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
            rows: vec![row(b"a", 10, b"x"), row(b"b", 20, b"y"), row(b"c", 30, b"z")],
            trailing_row_names: vec![bytes(b"stale1"), bytes(b"stale2")],
            extra_index_info: vec![],
            field_type_list_size: 100,
            unknown1: 0,
            unknown2: None,
            fields_size: 2,
        }],
    }
}

/// Put a Wolf 2.x crypt header of `header_len` bytes in front of `payload`, encrypted the way Wolf
/// 2.x did: seeds from header bytes 0, 3 and 9.
fn wolf2_encrypt(header: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut body = payload.to_vec();
    v2_0::encrypt(&mut body, [header[0], header[3], header[9]]);

    let mut raw = header.to_vec();
    raw.extend_from_slice(&body);
    raw
}

/// 20-byte map crypt headers: ordinary ones, a zero first byte, and two whose byte 1 is `0x50` -
/// the Wolf Pro marker - without being Pro.
fn map_headers() -> Vec<[u8; 20]> {
    let base: [u8; 20] = [
        0x9A, 0x13, 0x42, 0x77, 0x05, 0x28, 0x00, 0x31, 0x00, 0xD3, 0x30, 0x56, 0x71, 0x6B, 0x02, 0x3D, 0x1F, 0x44,
        0x24, 0x51,
    ];

    let mut zero_indicator = base;
    zero_indicator[0] = 0;

    let mut pro_lookalike = base;
    pro_lookalike[1] = 0x50;

    // Byte 5 is also `0x54` here, but 3.1's byte 7 (`0x4B`) is not.
    let mut pro_lookalike_54 = pro_lookalike;
    pro_lookalike_54[5] = 0x54;

    vec![base, zero_indicator, pro_lookalike, pro_lookalike_54]
}

#[test]
fn an_old_map_decrypts_parses_and_re_encodes_to_the_same_bytes() {
    let payload = a_map(true).dump();

    for header in map_headers() {
        let raw = wolf2_encrypt(&header, &payload);

        let decoded = Decoded::load(&raw, FileType::Map, None).expect("decoding");
        assert!(decoded.was_encrypted(), "{header:02x?}: the old wrapper was not undone");
        assert_eq!(decoded.bytes(), payload, "{header:02x?}: decoded bytes");

        let map = Map::parse(&mut decoded.cursor()).expect("parsing");
        assert!(map.legacy);
        assert_eq!(map, a_map(true), "{header:02x?}: parsed model");
        assert_eq!(map.dump(), payload, "{header:02x?}: dump");

        let back = DataFile::from_decoded(&decoded).finish().expect("re-encoding");
        assert_eq!(back, raw, "{header:02x?}: re-encoded bytes");
    }
}

#[test]
fn a_plain_map_with_its_magic_is_left_alone() {
    let raw = a_map(false).dump();

    let decoded = Decoded::load(&raw, FileType::Map, None).expect("decoding");
    assert!(!decoded.was_encrypted());
    assert_eq!(decoded.bytes(), raw);

    let map = Map::parse(&mut decoded.cursor()).expect("parsing");
    assert!(!map.legacy);
    assert_eq!(map, a_map(false));
    assert_eq!(DataFile::from_decoded(&decoded).finish().expect("re-encoding"), raw);
}

#[test]
fn pre_magic_common_events_keep_both_tail_shapes_per_event() {
    let events = some_common_events();
    let payload = events.dump();

    let back = CommonEvents::parse(&mut fenriir::rpg::coder::Cursor::new(&payload, false)).expect("parsing");
    assert_eq!(back, events);
    assert_eq!(back.dump(), payload);
}

#[test]
fn old_common_events_survive_a_header_that_looks_like_wolf_pro() {
    let payload = some_common_events().dump();

    // Byte 1 is the Pro marker and byte 5 is under 0x55, so the Pro 3.1 path would take this -
    // but 3.1 also fixes bytes 5 and 7, and neither matches.
    let header: [u8; 10] = [0xF9, 0x50, 0x19, 0x79, 0x5A, 0x4B, 0x00, 0x75, 0x00, 0xE1];
    let raw = wolf2_encrypt(&header, &payload);

    let decoded = Decoded::load(&raw, FileType::CommonEvent, None).expect("decoding");
    assert_eq!(decoded.bytes(), payload);

    let parsed = CommonEvents::parse(&mut decoded.cursor()).expect("parsing");
    assert_eq!(parsed, some_common_events());
    assert_eq!(DataFile::from_decoded(&decoded).finish().expect("re-encoding"), raw);
}

#[test]
fn a_project_keeps_the_row_names_its_dat_does_not_have_rows_for() {
    let database = a_database();
    let dat = database.dump_dat(false);
    let project = database.dump_project();

    let parsed = Database::parse(
        &mut fenriir::rpg::coder::Cursor::new(&dat, false),
        &mut fenriir::rpg::coder::Cursor::new(&project, false),
        false,
    )
    .expect("parsing");

    assert_eq!(parsed.types[0].rows.len(), 3);
    assert_eq!(
        parsed.types[0].trailing_row_names,
        vec![bytes(b"stale1"), bytes(b"stale2")]
    );
    assert_eq!(parsed, database);
    assert_eq!(parsed.dump_dat(false), dat);
    assert_eq!(parsed.dump_project(), project);
}

/// A mix of sizes around the boundaries the whole-archive ciphers work in, and data both
/// compressible and not.
fn archive_files() -> Vec<(String, Vec<u8>)> {
    let mut state = 0x1234_5678u32;
    let mut noise = |len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (state >> 16) as u8
            })
            .collect()
    };

    let mut files = Vec::new();
    for len in [0, 1, 15, 16, 17, 63, 64, 65, 1000, 4097] {
        files.push((format!("noise/{len}.bin"), noise(len)));
    }
    files.push((
        "text/repeat.txt".to_owned(),
        b"WOLF RPG Editor data block; ".repeat(900),
    ));
    files
}

#[test]
fn archives_round_trip_under_every_wolf_crypt_version() {
    for crypt_version in [0x12C, 0x14B, 0x15E] {
        let key = key_for(crypt_version).expect("a built-in key").key;

        let mut builder = Builder::new(Generation::V8).key(key).crypt_version(crypt_version);
        for (path, data) in archive_files() {
            builder.insert(path.as_bytes(), data).expect("inserting");
        }
        let bytes = builder.finish().expect("building");

        let (archive, detected) = detect::open(&bytes, &[]).expect("opening");
        assert_eq!(
            detected.key(),
            Some(key),
            "{crypt_version:#x}: the key was found by itself"
        );
        assert_eq!(archive.head().crypt_version(), crypt_version);

        for (path, data) in archive_files() {
            let entry = archive
                .entries()
                .iter()
                .find(|entry| entry.path == path.as_bytes())
                .unwrap_or_else(|| panic!("{crypt_version:#x}: {path} is missing"));
            assert_eq!(
                archive.read(entry).expect("reading"),
                data,
                "{crypt_version:#x}: {path}"
            );
        }

        let again = archive.rebuild().and_then(Builder::finish).expect("rebuilding");
        assert_eq!(again, bytes, "{crypt_version:#x}: the archive did not repack to itself");
    }
}

/// Build an archive of [`archive_files`] under `key` and `crypt_version`.
fn pack(key: &[u8], crypt_version: u16) -> Vec<u8> {
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(crypt_version);
    for (path, data) in archive_files() {
        builder.insert(path.as_bytes(), data).expect("inserting");
    }
    builder.finish().expect("building")
}

/// Whether `bytes` opens under `key` and holds exactly [`archive_files`].
fn holds_archive_files(bytes: &[u8], key: &[u8]) -> bool {
    let Ok(archive) = Archive::open(bytes, key) else {
        return false;
    };
    archive_files().iter().all(|(path, data)| {
        archive
            .entries()
            .iter()
            .find(|entry| entry.path == path.as_bytes())
            .is_some_and(|entry| archive.read(entry).is_ok_and(|got| got == *data))
    })
}

/// Wolf Pro 1010+ keys carry four more bytes past the key string's NUL, which DxLib reads from the
/// original buffer. Cutting the key at the NUL first - as this crate once did - loses them, and
/// with them every real Pro v1.1/v1.2 archive.
#[test]
fn pro_archive_keys_keep_their_bytes_past_the_nul() {
    let key = b"ProKey\0\x3E\x66\xCD\x76";

    for crypt_version in [1010, 1020] {
        let bytes = pack(key, crypt_version);
        assert!(
            holds_archive_files(&bytes, key),
            "{crypt_version}: opening with the full key"
        );
        assert!(
            !holds_archive_files(&bytes, b"ProKey"),
            "{crypt_version}: the bytes past the NUL went unused"
        );

        let archive = Archive::open(&bytes, key).expect("opening");
        let again = archive.rebuild().and_then(Builder::finish).expect("rebuilding");
        assert_eq!(again, bytes, "{crypt_version}: the archive did not repack to itself");
    }
}

/// A carrier for the ChaCha20 Pro variant, whose key is a pure function of the carrier's size -
/// sized so that key has a NUL inside the 46 bytes ChaCha20 reads, the case that used to fail.
fn cc2_carrier() -> Vec<u8> {
    let len = (1000..10_000u32)
        .find(|len| dxarckey::cc2::calc_key(*len).as_slice()[..46].contains(&0))
        .expect("some size gives a key with a NUL in it");
    let mut carrier = vec![0x55; len as usize];
    carrier[0] = 0xF1;
    carrier
}

#[test]
fn cc2_pro_keys_are_read_raw_nuls_and_all() {
    let mut carrier = cc2_carrier();
    let key = pro::dxarc_key(&mut carrier).expect("recovering the key").key_buffer();
    assert!(key[..46].contains(&0));

    let bytes = pack(&key, 0xC8);
    assert!(holds_archive_files(&bytes, &key));

    let archive = Archive::open(&bytes, &key).expect("opening");
    let again = archive.rebuild().and_then(Builder::finish).expect("rebuilding");
    assert_eq!(again, bytes, "the archive did not repack to itself");
}

/// The files of a small pre-3.x game: an encrypted map, encrypted common events, and a database.
fn game_files() -> Vec<(&'static str, Vec<u8>)> {
    let database = a_database();

    let map_header = map_headers()[2];
    let events_header: [u8; 10] = [0xF9, 0x50, 0x19, 0x79, 0x5A, 0x4B, 0x00, 0x75, 0x00, 0xE1];

    vec![
        ("MapData/000.mps", wolf2_encrypt(&map_header, &a_map(true).dump())),
        ("MapData/001.mps", a_map(false).dump()),
        (
            "BasicData/CommonEvent.dat",
            wolf2_encrypt(&events_header, &some_common_events().dump()),
        ),
        ("BasicData/DataBase.dat", database.dump_dat(false)),
        ("BasicData/DataBase.project", database.dump_project()),
    ]
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fenriir_synthetic_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("creating a temporary game folder");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_packed_game_passes_the_same_checks_a_real_one_does() {
    let dir = TempDir::new("packed");

    let key = key_for(0x14B).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x14B);
    for (path, data) in game_files() {
        builder.insert(path.as_bytes(), data).expect("inserting");
    }
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().expect("building")).unwrap();
    std::fs::write(dir.path().join("Game.exe"), b"").unwrap();

    assert_eq!(fixture_check::check(dir.path()).expect("opening the game"), 0);
}

/// A Pro game: the key comes from the carrier next to `Data.wolf`, and the carrier itself is not
/// a data archive. `DataFiles::load` has to do both without being told.
#[test]
fn a_packed_pro_game_passes_the_same_checks_a_real_one_does() {
    let dir = TempDir::new("packed_pro");

    let carrier = cc2_carrier();
    let key = pro::dxarc_key(&mut carrier.clone())
        .expect("recovering the key")
        .key_buffer();

    let mut builder = Builder::new(Generation::V8).key(&key).crypt_version(0xC8);
    for (path, data) in game_files() {
        builder.insert(path.as_bytes(), data).expect("inserting");
    }
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().expect("building")).unwrap();
    std::fs::write(dir.path().join("Game.wolf"), carrier).unwrap();
    std::fs::write(dir.path().join("GamePro.exe"), b"").unwrap();

    let game = Game::open(dir.path()).expect("opening the game");
    assert!(game.is_pro());
    assert_eq!(game.data_archives().count(), 1, "the carrier is not a data archive");

    assert_eq!(fixture_check::check(dir.path()).expect("opening the game"), 0);
}

#[test]
fn an_unpacked_game_passes_the_same_checks_a_real_one_does() {
    let dir = TempDir::new("unpacked");

    for (path, data) in game_files() {
        let file = dir.path().join("Data").join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, data).unwrap();
    }

    assert_eq!(fixture_check::check(dir.path()).expect("opening the game"), 0);
}

/// A protected Game.dat records its *on-disk* length, which is longer than the dump by the Pro
/// header. `fix_up` once assumed the two were equal and wrote a size and offsets the real engine
/// rejected (a load-error popup); it has to move all three by the growth alone.
#[test]
fn game_dat_fix_up_shifts_the_size_and_offsets_by_the_change_in_length() {
    let seed = GameDat {
        is_utf8: true,
        unknown1: bytes(b""),
        string_count: 9,
        title: bytes(b"Original title"),
        magic_string: bytes(b"0000-0000"),
        decrypt_key: bytes(b"key"),
        font: bytes(b"font"),
        sub_fonts: [bytes(b"a"), bytes(b"b"), bytes(b"c")],
        default_pc_graphic: bytes(b"pc.png"),
        title_plus: Some(bytes(b"")),
        road_img: None,
        gauge_img: None,
        start_up_msg: None,
        title_msg: None,
        unknown_string14: None,
        file_size: 0,
        unknown_size: 0,
        unknown_word_data: bytes(b""),
        int_offset1: 0,
        int_offset2: 0,
        unknown2: bytes(b"tail"),
        parsed_len: 0,
    };
    let dumped = seed.dump(false);

    // The on-disk size sits 133 bytes above the dump, as in a real protected Game.dat.
    let mut game_dat = GameDat::parse(&mut Cursor::new(&dumped, true), false).unwrap();
    game_dat.file_size = dumped.len() as u32 + 133;
    game_dat.int_offset1 = 100;
    game_dat.int_offset2 = 200;
    assert_eq!(game_dat.parsed_len as usize, dumped.len());

    game_dat.title = bytes(b"A much longer replacement title");
    game_dat.fix_up(false);

    let growth = game_dat.dump(false).len() as u32 - dumped.len() as u32;
    assert_eq!(growth, 31 - 14);
    assert_eq!(game_dat.file_size, dumped.len() as u32 + 133 + growth);
    assert_eq!(
        (game_dat.int_offset1, game_dat.int_offset2),
        (100 + growth, 200 + growth)
    );

    // A second call changes nothing.
    let once = game_dat.clone();
    game_dat.fix_up(false);
    assert_eq!(game_dat, once);
}

/// A `.project` is XORed with `rand()` seeded by a key Wolf holds in a signed `char`, so a key of
/// 128 or more reaches `srand` sign-extended. Zero-extending it decodes every database of a Wolf
/// 3.1 Pro game to garbage. These are the first four bytes of a real one: the type count, 20,
/// under key byte 0xE3, which is -29.
#[test]
fn a_project_key_of_128_or_more_seeds_the_stream_sign_extended() {
    let on_disk = [0xD3, 0x8F, 0x49, 0x99];

    // `Decoded::proj_key` reports 3.1's key sign-extended: 0xE3 is 0xFFE3.
    let decoded = Decoded::load(&on_disk, FileType::Project, Some(0xFFE3)).unwrap();
    assert_eq!(decoded.bytes(), [0x14, 0, 0, 0]);

    // The encode side has to agree, or a re-encoded project would not match what was read.
    assert_eq!(DataFile::from_decoded(&decoded).finish().unwrap(), on_disk);

    // Below 128 the two extensions are the same, so keys that always worked keep working.
    let low = Decoded::load(&on_disk, FileType::Project, Some(0x63)).unwrap();
    assert_eq!(DataFile::from_decoded(&low).finish().unwrap(), on_disk);
}

/// Wolf 3.3's key reaches `srand` zero-extended - the opposite of 3.1's. These are the first four
/// bytes of the 3.396 editor's real `SysDatabase.project` (the type count, 28) under key byte 0x87.
#[test]
fn a_wolf_3_3_project_key_of_128_or_more_seeds_the_stream_zero_extended() {
    let on_disk = [0xC3, 0x42, 0x85, 0x28];

    let decoded = Decoded::load(&on_disk, FileType::Project, Some(0x87)).unwrap();
    assert_eq!(decoded.bytes(), [0x1C, 0, 0, 0]);
    assert_eq!(DataFile::from_decoded(&decoded).finish().unwrap(), on_disk);
}

/// The packer behind Wolf 3.273 gives the root one child head more than it has children and
/// leaves it zeroed, sharing the root's name record. Read as a file it made the archive come back
/// four bytes longer and listed a phantom empty-named entry.
#[test]
fn a_zeroed_spare_head_in_the_root_is_not_an_entry_and_survives_a_rebuild() {
    let key = key_for(0x14B).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x14B);
    builder.insert(b"MapData/a.mps", vec![1, 2, 3, 4]).expect("inserting");
    // Enough incompressible bytes for the whole-archive cipher, which wants a body of 0x400 or more.
    builder
        .insert(
            b"b.txt",
            (0..4096u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect(),
        )
        .expect("inserting");
    builder.root.children.push(Node::File(File {
        name: Vec::new(),
        attributes: 0,
        time: [0; 3],
        data: Vec::new(),
    }));
    let bytes = builder.finish().expect("building");

    let archive = Archive::open(&bytes, key).expect("opening");
    assert_eq!(archive.entries().len(), 2, "the spare head is padding, not a file");
    assert_eq!(
        archive.rebuild().expect("taking apart").finish().expect("rebuilding"),
        bytes
    );
}

/// A Wolf 2.x save is an old map's cipher: a 20-byte header whose bytes 0, 3 and 9 seed three XOR
/// passes over the rest. The three seeds below are a real save's (191, 223, 59), and the payload
/// opens the way the seven real ones do: the lead byte, a `u16` length, the title and its NUL.
#[test]
fn a_raw_save_encrypts_back_to_the_bytes_it_was_decrypted_from() {
    let mut header = [0u8; CRYPT_HEADER_SIZE];
    header[0] = 191;
    header[3] = 223;
    header[9] = 59;

    let mut payload = vec![LEAD_BYTE, 14, 0];
    payload.extend_from_slice(b"sword of mind\0");
    payload.resize(4096, 0);
    payload[2000] = 0x5A;
    let save = RawSave {
        header,
        payload,
        generation: SaveGeneration::Seeded,
    };

    let on_disk = save.dump();
    assert_eq!(on_disk.len(), CRYPT_HEADER_SIZE + save.payload.len());
    assert_ne!(
        on_disk[CRYPT_HEADER_SIZE..],
        save.payload[..],
        "the payload is encrypted"
    );

    // Byte 2 of the header is the checksum of the payload, which `dump` fills in: the save as
    // built had none, so the round trip differs there and nowhere else.
    let checksum = save.payload.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    assert_eq!(on_disk[2], checksum);
    let parsed = RawSave::parse(&on_disk).unwrap();
    assert_eq!(parsed.payload, save.payload);
    assert_eq!(parsed.dump(), on_disk, "from then on it is stable");

    // Each pass keeps only the low three bits of its stream, so a payload of zeros encrypts to
    // bytes below 8 - which is how the real saves look from outside, and what located the scheme.
    let zeros = RawSave {
        header,
        payload: [vec![LEAD_BYTE], vec![0; 999]].concat(),
        generation: SaveGeneration::Seeded,
    };
    assert!(zeros.dump()[CRYPT_HEADER_SIZE + 1..].iter().all(|&byte| byte < 8));
}

/// What `RawSave::parse` refuses: a file too short for the header, and one that decrypts to
/// something else than a save of this generation - which is all it can say about a later one.
#[test]
fn a_file_that_is_not_a_wolf_2_save_is_refused() {
    use fenriir::error::WolfError;

    assert_eq!(
        RawSave::parse(&[0; CRYPT_HEADER_SIZE - 1]),
        Err(WolfError::Truncated { what: "crypt header" })
    );

    let other = RawSave {
        header: [7; CRYPT_HEADER_SIZE],
        payload: vec![LEAD_BYTE ^ 1; 64],
        generation: SaveGeneration::Seeded,
    };
    assert_eq!(RawSave::parse(&other.dump()), Err(WolfError::BadMagic));

    // A header and nothing after it has no lead byte to find.
    assert_eq!(RawSave::parse(&[0; CRYPT_HEADER_SIZE]), Err(WolfError::BadMagic));
}

/// A save with every record empty, at `version`.
#[allow(clippy::default_trait_access)]
fn blank_save(version: u16) -> Save {
    use fenriir::rpg::save::{
        parts::{Part1, Part2, Part3, Part4, Part5, Part7},
        variables::VariableDatabase,
    };

    Save {
        header: [0; CRYPT_HEADER_SIZE],
        generation: SaveGeneration::Seeded,
        name: Default::default(),
        version,
        part1: Part1::default(),
        part2: Part2::default(),
        part3: Part3::default(),
        part4: Part4::default(),
        part5: Part5::default(),
        variables: VariableDatabase::default(),
        part7: Part7::default(),
    }
}

/// Every file version the format has a gate at, and one either side: writing an empty save and
/// reading it back has to agree with itself, which only holds if a field's condition is the same
/// to the reader and the writer.
#[test]
fn a_typed_save_survives_a_round_trip_at_every_version_boundary() {
    const BOUNDARIES: [u16; 39] = [
        0x30, 0x5F, 0x60, 0x61, 0x62, 0x63, 0x64, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x6B, 0x6E, 0x6F, 0x70, 0x71, 0x72,
        0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x7B, 0x7F, 0x80, 0x81, 0x82, 0x84, 0x85, 0x87, 0x89, 0x8A, 0x8B, 0x8C,
        0x8D, 0x8E, 0x92,
    ];

    for version in BOUNDARIES {
        let mut save = blank_save(version);
        save.name.set_text(b"a title");

        let bytes = save.dump();
        let parsed = Save::parse(&bytes).unwrap_or_else(|err| panic!("version {version:#x}: {err}"));
        assert_eq!(parsed.version, version);
        assert_eq!(parsed.name.text(), b"a title");
        assert_eq!(parsed.dump(), bytes, "version {version:#x}");
    }
}

/// A save newer than the layout is refused, and so is one with something after its last record.
#[test]
fn a_typed_save_refuses_what_it_cannot_place() {
    use fenriir::error::WolfError;

    let mut raw = blank_save(0x6F).to_raw();

    // The version is the u16 right after the lead byte and the (empty) title's length.
    let mut newer = raw.clone();
    newer.payload[3] = 0x8F;
    assert!(matches!(
        Save::from_raw(&newer),
        Err(WolfError::Malformed { what, .. }) if what.contains("not known")
    ));

    // An extra byte before the end marker leaves the records ending early.
    let last = raw.payload.len() - 1;
    raw.payload.insert(last, 0xAA);
    assert!(matches!(
        Save::from_raw(&raw),
        Err(WolfError::TrailingBytes { remaining: 1 })
    ));
}

/// With the `serde` feature a save is also JSON, and comes back from it unchanged.
#[cfg(feature = "serde")]
#[test]
fn a_typed_save_survives_json() {
    let mut save = blank_save(0x8E);
    save.name.set_text(b"a title");
    save.part1.grid.cells = Some(vec![1, 2, 3]);
    save.part1.grid.rows = 1;
    save.part1.grid.cols = 1;

    let json = serde_json::to_string(&save).unwrap();
    let back: Save = serde_json::from_str(&json).unwrap();
    assert_eq!(back, save);
    assert_eq!(back.dump(), save.dump());
}

/// The Wolf 3.3x editor's saves: an MT19937 keystream over the header and an LZ4 block, with the
/// two sizes in the header. A save that goes through the whole path comes back equal - though not
/// necessarily as the same LZ4 bytes - and the keystream is the same primitive as the 3.3 data files.
#[test]
fn a_compressed_save_survives_a_round_trip_through_the_cipher_and_lz4() {
    for version in [0x6F, 0x8E, 0x92] {
        let mut save = blank_save(version);
        save.generation = SaveGeneration::Compressed;
        // Header bytes 0, 1 and 5 seed the keystream and byte 6 says the text is UTF-8.
        save.header = [
            0x27, 0xF2, 0x63, 0xB2, 0x02, 0x51, 0x55, 0x2C, 0x02, 0x7E, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ];
        save.name
            .set_text(b"a title long enough for the compressor to find a repeat: a title long enough");
        save.part1
            .name
            .set_text(b"padding padding padding padding padding padding");

        let bytes = save.dump();
        assert!(bytes.len() > 28, "the header and a block");
        let parsed = Save::parse(&bytes).unwrap_or_else(|err| panic!("version {version:#x}: {err}"));
        // `VersionedTexts` always writes the version's padding strings, so compare what was set.
        assert_eq!(parsed.name, save.name, "version {version:#x}");
        assert_eq!(parsed.part1.name, save.part1.name, "version {version:#x}");
        assert_eq!(parsed.header, save.header);
        assert_eq!(parsed.generation, SaveGeneration::Compressed);
        assert!(parsed.is_utf8());

        // Stable from then on.
        assert_eq!(parsed.dump(), bytes);
    }
}

/// A header whose sizes do not add up is not a compressed save, and one whose decoded size could
/// not come out of its block - LZ4 expands a byte to at most 255 - is refused before it becomes an
/// allocation.
#[test]
fn a_compressed_save_with_sizes_that_do_not_fit_is_refused() {
    use fenriir::error::WolfError;

    let mut save = blank_save(0x92);
    save.generation = SaveGeneration::Compressed;
    save.header = [
        0x27, 0xF2, 0x63, 0xB2, 0x02, 0x51, 0x55, 0x2C, 0x02, 0x7E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let good = save.dump();
    assert!(Save::parse(&good).is_ok());

    // The file now has a byte the header's encoded size does not count.
    let mut longer = good;
    longer.push(0);
    assert_eq!(RawSave::parse(&longer), Err(WolfError::BadMagic));

    // File versions 0x8F to 0x91 are not known, and say so.
    for version in [0x8F, 0x90, 0x91, 0x93] {
        let mut unknown = blank_save(0x92);
        unknown.version = version;
        assert!(
            matches!(Save::parse(&unknown.dump()), Err(WolfError::Malformed { .. })),
            "version {version:#x}"
        );
    }
}

#[test]
fn an_insert_that_cannot_be_made_changes_nothing() {
    let mut builder = Builder::new(Generation::V8);
    builder.insert(b"file", vec![1]).expect("inserting");
    builder.insert(b"dir/inner", vec![2]).expect("inserting");
    let before = format!("{:?}", builder.root.children);

    let too_deep = "d/".repeat(258);
    for path in [&b""[..], b"file/inner", b"dir", too_deep.as_bytes()] {
        assert!(
            builder.insert(path, vec![3]).is_err(),
            "{}",
            String::from_utf8_lossy(path)
        );
    }
    assert_eq!(format!("{:?}", builder.root.children), before);
}

/// `表` ends in the byte for `\`, which is not a separator there.
#[test]
fn a_shift_jis_name_is_not_split_inside_a_character() {
    let mut builder = Builder::new(Generation::V8);
    builder.insert(b"dir\\\x95\x5c.png", vec![1]).expect("inserting");

    assert!(builder.replace(b"dir/\x95\x5c.png", vec![2]));
    let Some(Node::File(file)) = builder.node_mut(b"dir/\x95\x5c.png") else {
        panic!("the file is where it was put");
    };
    assert_eq!(
        (file.name.as_slice(), file.data.as_slice()),
        (&b"\x95\x5c.png"[..], &[2][..])
    );
}

#[test]
fn inserting_over_a_file_keeps_its_anti_extraction_notice() {
    let notice = b"Extracting data from encrypted files violates the guidelines.\0";
    let mut builder = Builder::new(Generation::V8);
    builder
        .insert(b"Game.dat", [&notice[..], b"old"].concat())
        .expect("inserting");
    builder.insert(b"Game.dat", b"new".to_vec()).expect("inserting");

    let Some(Node::File(file)) = builder.node_mut(b"Game.dat") else {
        panic!("still there");
    };
    assert_eq!(file.data, [&notice[..], b"new"].concat());
}

#[test]
fn a_crypt_version_needs_a_v8_archive() {
    let key = key_for(0x14B).expect("a built-in key").key;
    for generation in [Generation::V5, Generation::V6] {
        let builder = Builder::new(generation).key(key).crypt_version(0x14B);
        assert!(builder.finish().is_err(), "{generation:?}");
    }
}

#[test]
fn a_callers_key_is_tried_before_the_built_in_one_for_its_crypt_version() {
    let own: &[u8] = b"a-key-of-its-own";
    let mut builder = Builder::new(Generation::V8).key(own).crypt_version(0x13A);
    builder.insert(b"a.txt", vec![7; 100]).expect("inserting");
    let bytes = builder.finish().expect("building");

    let extra = [own];
    assert_eq!(detect::detect(&bytes, &extra), Ok(detect::Detected::Custom(own)));
    // A key that does not open it still leaves the built-in one to be reported.
    let wrong: [&[u8]; 1] = [b"wrong"];
    assert!(matches!(detect::detect(&bytes, &wrong), Ok(detect::Detected::Known(_))));
}

/// One archive per folder: each unpacks into the folder it is named for, so equal names in two of
/// them stay two files.
#[test]
fn per_folder_archives_are_extracted_into_their_own_folders() {
    let root = std::env::temp_dir().join(format!("fenriir_per_folder_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("Data")).unwrap();

    let key: &[u8] = b"a-key-of-its-own";
    for folder in ["Picture", "SystemFile"] {
        let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
        builder
            .insert(b"icon.png", folder.as_bytes().to_vec())
            .expect("inserting");
        let path = root.join("Data").join(format!("{folder}.wolf"));
        std::fs::write(path, builder.finish().expect("building")).unwrap();
    }

    let out = root.join("out");
    let written = Game::open(&root).unwrap().extract_all(&out, &[key]).unwrap();

    assert_eq!(written, 2);
    for folder in ["Picture", "SystemFile"] {
        assert_eq!(
            std::fs::read(out.join(folder).join("icon.png")).unwrap(),
            folder.as_bytes()
        );
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_model_that_would_not_read_back_is_invalid() {
    let command = |args: usize| Command {
        kind: CommandKind::Message,
        args: vec![0; args],
        string_args: Vec::new(),
        indent: 0,
        move_route: None,
        terminator: 0,
        v35_unknown: Bytes::default(),
    };
    assert!(command(254).validate(false).is_ok());
    assert!(command(255).validate(false).is_err());
    assert!(
        Command {
            terminator: 1,
            ..command(0)
        }
        .validate(false)
        .is_err()
    );

    let mut map = a_map(false);
    assert_eq!(map.validate(), Ok(()));
    map.width += 1;
    assert!(map.validate().is_err());

    // A layout the parser cannot read back is refused too: Wolf 3.5's fields without its tail.
    let mut map = a_map(false);
    map.version = fenriir::rpg::map::VERSION_V35;
    map.layers = 2;
    assert!(map.validate().is_err());

    let mut events = some_common_events();
    assert_eq!(events.validate(), Ok(()));
    events.legacy = false;
    assert!(events.validate().is_err());

    let mut database = a_database();
    assert_eq!(database.validate(), Ok(()));
    database.types[0].rows[1].int_values.push(0);
    assert!(database.validate().is_err());
}

/// The old cipher is vouched for by one byte, which a newer save matches once in 256 headers.
#[test]
fn a_compressed_save_is_never_mistaken_for_an_older_one() {
    let mut save = blank_save(0x92);
    save.generation = SaveGeneration::Compressed;
    let mut raw = save.to_raw();

    for header_byte in 0..=u16::MAX {
        [raw.header[3], raw.header[9]] = header_byte.to_le_bytes();
        let parsed = RawSave::parse(&raw.dump()).expect("a save");
        assert_eq!(parsed.generation, SaveGeneration::Compressed, "{header_byte:#x}");
    }
}

#[test]
fn a_pro_key_passed_as_an_extra_key_opens_a_pro_archive() {
    let key = pro::dxarc_key(&mut cc2_carrier())
        .expect("recovering the key")
        .key_buffer();
    let bytes = pack(&key, 0xC8);

    let extra = [key.as_slice()];
    let (archive, detected) = detect::open(&bytes, &extra).expect("opening");
    assert_eq!(detected, detect::Detected::Custom(&key));
    let entries = archive.entries().to_vec();

    let (owned, _) = detect::open_owned(bytes.clone(), &extra).expect("opening an owned copy");
    assert_eq!(owned.entries(), entries);
    for entry in &entries {
        assert_eq!(owned.read(entry).unwrap(), archive.read(entry).unwrap());
    }

    let wrong: [&[u8]; 1] = [b"wrong"];
    assert!(matches!(
        detect::detect(&bytes, &wrong),
        Ok(detect::Detected::NeedsProKey { .. })
    ));
}

#[test]
fn old_data_files_that_look_like_wolf_3_3_or_3_5_are_still_read_as_old() {
    let events = some_common_events().dump();
    let database = a_database().dump_dat(true);

    for crypt_byte in [0x55, 0x56, 0x57, 0x60] {
        let header: [u8; 10] = [0xF9, 0x50, 0x19, 0x79, 0x5A, crypt_byte, 0x00, 0x75, 0x00, 0xE1];
        for (file_type, payload) in [(FileType::CommonEvent, &events), (FileType::DataBase, &database)] {
            let raw = wolf2_encrypt(&header, payload);
            let decoded = Decoded::load(&raw, file_type, None).expect("decoding");
            assert_eq!(decoded.bytes(), payload, "{file_type:?} {crypt_byte:#x}");
            assert_eq!(DataFile::from_decoded(&decoded).finish().unwrap(), raw);
        }
    }
}

#[test]
fn a_stray_file_beside_data_does_not_hide_it() {
    let dir = TempDir::new("stray");
    std::fs::create_dir_all(dir.path().join("Data")).unwrap();
    std::fs::write(dir.path().join("Data").join("MapData.wolf"), b"").unwrap();
    std::fs::write(dir.path().join("snapshot_blob.bin"), b"").unwrap();

    let game = Game::open(dir.path()).unwrap();
    assert_eq!(game.data_folder(), dir.path().join("Data"));

    // A `data.<ext>` in the game folder still wins, and brings only itself.
    std::fs::write(dir.path().join("Data.wolf"), b"").unwrap();
    let game = Game::open(dir.path()).unwrap();
    assert_eq!(game.archives(), [dir.path().join("Data.wolf")]);
}

#[test]
fn a_packed_file_hides_the_loose_one_in_a_per_folder_game() {
    let dir = TempDir::new("per_folder_names");
    let data = dir.path().join("Data");
    std::fs::create_dir_all(data.join("BasicData")).unwrap();
    std::fs::write(data.join("BasicData").join("DataBase.dat"), b"stale").unwrap();

    let key = key_for(0x13A).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
    builder.insert(b"DataBase.dat", b"packed".to_vec()).unwrap();
    std::fs::write(data.join("BasicData.wolf"), builder.finish().unwrap()).unwrap();

    let files = DataFiles::load(&Game::open(dir.path()).unwrap(), &[]).unwrap();
    let found: Vec<_> = files
        .raw()
        .iter()
        .map(|(name, _, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    assert_eq!(found, [("BasicData/DataBase.dat", &b"packed"[..])]);
}

#[test]
fn two_entries_that_would_become_one_file_are_not_both_extracted() {
    let dir = TempDir::new("collision");
    let key = key_for(0x13A).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
    builder.insert(b"\x82\xa0.png", vec![1]).unwrap();
    // The same name in UTF-8.
    builder.insert("あ.png".as_bytes(), vec![2]).unwrap();
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().unwrap()).unwrap();

    let result = Game::open(dir.path()).unwrap().extract_all(dir.path().join("out"), &[]);
    assert!(matches!(result, Err(GameError::Collision(_))), "{result:?}");
}

#[test]
fn a_bad_entry_extracts_nothing_of_its_archive() {
    let dir = TempDir::new("bad_entry_first");
    let key = key_for(0x13A).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
    builder.insert(b"a.png", vec![1]).unwrap();
    builder.insert(b"../escape.png", vec![2]).unwrap();
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().unwrap()).unwrap();

    let out = dir.path().join("out");
    let result = Game::open(dir.path()).unwrap().extract_all(&out, &[]);
    assert!(matches!(result, Err(GameError::UnsafePath(_))), "{result:?}");
    assert!(!out.join("a.png").exists());
}

#[test]
fn a_builder_matches_names_as_the_game_does_and_refuses_ones_it_cannot_reopen() {
    let mut builder = Builder::new(Generation::V8);
    builder.insert(b"BasicData/Game.dat", vec![1]).unwrap();
    builder.insert(b"basicdata/GAME.DAT", vec![2]).unwrap();
    assert!(builder.replace(b"BASICDATA/game.dat", vec![3]));
    assert_eq!(builder.root.children.len(), 1);

    assert!(builder.insert(&[b'a'; 4097], Vec::new()).is_err());
    builder.insert(&[b'a'; 4096], Vec::new()).unwrap();
    let packed = builder.finish().unwrap();
    assert_eq!(Archive::open(&packed, b"").unwrap().entries().len(), 2);
}

#[test]
fn data_file_names_are_matched_whole_and_paired_whatever_their_case() {
    assert_eq!(game::classify("BasicData\\Game.dat"), Some(FileType::GameDat));
    assert_eq!(game::classify("SaveGame.dat"), None);
    assert_eq!(game::classify("SysDataBaseBasic.dat"), None);

    let files = [("DataBase.Project".to_string(), FileType::Project, Vec::new())];
    assert_eq!(game::project_index(&files, "DataBase.dat"), Some(0));
}

#[test]
fn a_database_cannot_declare_far_more_fields_than_it_has() {
    let mut database = a_database();
    database.validate().unwrap();

    database.types[0].field_type_list_size = u32::MAX;
    assert!(matches!(database.validate(), Err(WolfError::Invalid { .. })));

    database.types[0].field_type_list_size = 100;
    database.types[0].fields_size = u32::MAX;
    assert!(matches!(database.validate(), Err(WolfError::Invalid { .. })));
}

#[test]
#[allow(clippy::large_stack_arrays)]
fn a_save_that_would_not_read_back_is_invalid() {
    use fenriir::rpg::save::variables::{Row, VariableType};

    let mut save = blank_save(0x92);
    save.variables.types.0.push(VariableType {
        kinds: vec![0],
        rows: vec![Row {
            numbers: vec![7],
            strings: Vec::new(),
        }],
        ..VariableType::default()
    });
    save.validate().unwrap();
    Save::parse(&save.dump()).unwrap().validate().unwrap();

    let mut short_row = save.clone();
    short_row.variables.types.0[0].rows[0].numbers.clear();
    let mut short_grid = save.clone();
    short_grid.part1.grid.rows = 1;
    short_grid.part1.grid.cols = 1;
    short_grid.part1.grid.cells = Some(vec![1]);
    let mut long_text = save.clone();
    long_text.name.set_text(&[b'a'; 0x1_0000]);

    for broken in [short_row, short_grid, long_text] {
        assert!(matches!(broken.validate(), Err(WolfError::Invalid { .. })));
    }
}

#[cfg(feature = "serde")]
#[test]
fn a_command_kind_reads_from_a_signed_number() {
    use serde::{
        Deserialize,
        de::value::{Error, I64Deserializer},
    };

    let read = |code| CommandKind::deserialize(I64Deserializer::<Error>::new(code));
    assert_eq!(read(101).unwrap(), CommandKind::from_code(101));
    assert!(read(-1).is_err());
}

#[test]
fn a_game_folder_and_its_executable_are_found_whatever_their_case() {
    let dir = TempDir::new("case");
    std::fs::create_dir_all(dir.path().join("data")).unwrap();
    std::fs::write(dir.path().join("data").join("MapData.wolf"), b"").unwrap();
    std::fs::write(dir.path().join("GAME.EXE"), b"").unwrap();

    let game = Game::open(dir.path()).unwrap();
    assert!(game.data_folder().file_name().unwrap().eq_ignore_ascii_case("data"));
    assert_eq!(game.archives().len(), 1);
    assert!(game.has_executable());
}

#[test]
fn entries_that_differ_only_in_case_are_one_file_on_extraction() {
    let dir = TempDir::new("case_collision");
    let key = key_for(0x13A).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
    for name in [&b"Pic.png"[..], b"pic.png"] {
        // `insert` would merge the two, as the game does; a tree built by hand can still hold both.
        builder.root.children.push(Node::File(File {
            name: name.to_vec(),
            attributes: 0,
            time: [0; 3],
            data: vec![1],
        }));
    }
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().unwrap()).unwrap();

    let result = Game::open(dir.path()).unwrap().extract_all(dir.path().join("out"), &[]);
    assert!(matches!(result, Err(GameError::Collision(_))), "{result:?}");
}

#[test]
fn a_tileset_with_the_pro_marker_in_a_wolf_2_game_is_read_as_wolf_2() {
    let dir = TempDir::new("tileset");
    let basic = dir.path().join("Data").join("BasicData");
    std::fs::create_dir_all(&basic).unwrap();

    // Bytes 1 and 5 of a 2.x crypt header are random; these two are the Pro marker and a 3.5 version.
    let tileset: Vec<u8> = (0..400u32).map(|at| (at * 7) as u8).collect();
    let marked: [u8; 10] = [0xF9, 0x50, 0x19, 0x79, 0x5A, 0x58, 0x00, 0x75, 0x00, 0xE1];
    let plain: [u8; 10] = [0xF9, 0x11, 0x19, 0x79, 0x5A, 0x31, 0x00, 0x75, 0x00, 0xE1];
    let events = some_common_events().dump();
    std::fs::write(basic.join("TileSetData.dat"), wolf2_encrypt(&marked, &tileset)).unwrap();
    std::fs::write(basic.join("CommonEvent.dat"), wolf2_encrypt(&plain, &events)).unwrap();

    let files = DataFiles::load(&Game::open(dir.path()).unwrap(), &[]).unwrap();
    let decoded = files.decode_all().unwrap();
    let found = decoded
        .iter()
        .find(|file| file.file_type == FileType::TileSetData)
        .unwrap();
    assert_eq!(found.decoded.bytes(), tileset);
    assert_eq!(DataFile::from_decoded(&found.decoded).finish().unwrap(), found.raw);
}

#[test]
fn a_tree_nested_deeper_than_an_archive_reads_is_refused() {
    let leaf = |children| Dir {
        name: b"d".to_vec(),
        attributes: 0x10,
        time: [0; 3],
        children,
    };
    let mut node = leaf(Vec::new());
    for _ in 0..300 {
        node = leaf(vec![Node::Dir(node)]);
    }

    let mut builder = Builder::new(Generation::V8);
    builder.root.children.push(Node::Dir(node));
    assert!(matches!(builder.finish(), Err(DxaError::Invalid { .. })));
}

#[test]
fn an_archive_under_a_whole_archive_cipher_opens_from_its_own_buffer() {
    let key = key_for(0x15E).expect("a built-in key").key;
    let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x15E);
    let body: Vec<u8> = (0..4000u32).map(|at| (at * 31 % 251) as u8).collect();
    builder.insert(b"BasicData/Game.dat", body.clone()).unwrap();
    builder.insert(b"MapData/Map001.mps", vec![7; 3000]).unwrap();
    let bytes = builder.finish().unwrap();

    let borrowed = Archive::open(&bytes, key).unwrap();
    let owned = Archive::open_owned(bytes.clone(), key).unwrap();
    let (detected, _) = detect::open_owned(bytes.clone(), &[]).unwrap();

    for archive in [&owned, &detected] {
        assert_eq!(archive.entries(), borrowed.entries());
        for entry in borrowed.entries() {
            assert_eq!(archive.read(entry).unwrap(), borrowed.read(entry).unwrap());
        }
    }
    let game_dat = owned
        .entries()
        .iter()
        .find(|entry| entry.path == b"BasicData/Game.dat")
        .unwrap();
    assert_eq!(owned.read(game_dat).unwrap(), body);
}

#[cfg(unix)]
#[test]
fn a_link_back_up_the_tree_is_not_followed_when_reading_loose_files() {
    let dir = TempDir::new("link_loop");
    let data = dir.path().join("Data");
    std::fs::create_dir_all(data.join("MapData")).unwrap();
    std::fs::write(data.join("MapData").join("Map001.mps"), b"x").unwrap();
    std::os::unix::fs::symlink(&data, data.join("MapData").join("up")).unwrap();

    let files = DataFiles::load(&Game::open(dir.path()).unwrap(), &[]).unwrap();
    assert_eq!(files.raw().len(), 1);
}

/// A payload of another length goes back through every layer a data file can carry: the ciphers
/// and the LZ4 sizes depend on the length, and a translation always changes it.
#[test]
fn a_payload_of_another_length_re_encodes_through_every_layer() {
    // A Wolf Pro header: the marker in byte 1, a version in byte 5, and a zero first byte so that
    // it is not mistaken for a 2.x crypt header.
    let mut pro_header: Vec<u8> = (0..143u32).map(|at| (at * 13 + 5) as u8).collect();
    pro_header[0] = 0;
    pro_header[1] = 0x50;

    let mut pro33 = pro_header.clone();
    pro33[5] = 0x55;
    let mut pro35 = pro_header;
    pro35[5] = 0x57;

    let body: Vec<u8> = (0..60u32).map(|at| (at * 7 + 1) as u8).collect();
    let mut wolf33 = pro33;
    wolf33.extend_from_slice(&body);
    let magic = FileKind::GameDat.magic();
    let wolf35 = [&magic[..], &body].concat();

    let mut packed = a_map(false);
    packed.version = 0x65;

    let steps = |step| Encoding::from_steps(vec![step]);
    let cases = [
        (
            "Wolf 2.x",
            FileType::CommonEvent,
            wolf2_encrypt(
                &[0xF9, 0x11, 0x19, 0x79, 0x5A, 0x31, 0x00, 0x75, 0x00, 0xE1],
                &some_common_events().dump(),
            ),
            "V2_0",
        ),
        (
            "Wolf 3.3",
            FileType::GameDat,
            DataFile::new(
                wolf33,
                steps(Step::V3_3 {
                    seed_indices: GAME_DAT_SEEDS,
                }),
            )
            .finish()
            .unwrap(),
            "V3_3",
        ),
        (
            "Wolf 3.5",
            FileType::GameDat,
            DataFile::new(
                wolf35,
                steps(Step::V3_5 {
                    header: pro35,
                    kind: FileKind::GameDat,
                }),
            )
            .finish()
            .unwrap(),
            "V3_5",
        ),
        (
            "LZ4",
            FileType::Map,
            DataFile::new(packed.dump(), steps(Step::Lz4 { header_len: 25 }))
                .finish()
                .unwrap(),
            "Lz4",
        ),
    ];

    for (name, file_type, raw, step) in cases {
        let decoded = Decoded::load(&raw, file_type, None).expect(name);
        assert!(
            format!("{:?}", decoded.encoding().steps()).contains(step),
            "{name}: {:?}",
            decoded.encoding()
        );

        for extra in [0usize, 1, 37, 5000] {
            let mut payload = decoded.bytes().to_vec();
            payload.resize(payload.len() + extra, 0xA5);

            let mut file = DataFile::from_decoded(&decoded);
            file.set_payload(payload.clone());
            let written = file.finish().expect(name);
            if extra == 0 {
                assert_eq!(written, raw, "{name}: untouched");
            }

            let again = Decoded::load(&written, file_type, None).expect(name);
            assert_eq!(again.bytes(), payload, "{name}: +{extra} bytes");
        }
    }
}

/// A packed map whose LZ4 header claims `claimed` bytes behind a body of `body` zeros.
fn packed_map_claiming(claimed: u32, body: usize) -> Vec<u8> {
    let mut map = a_map(false);
    map.version = 0x65;

    let mut raw = map.dump()[..25].to_vec();
    raw.extend_from_slice(&claimed.to_le_bytes());
    raw.extend_from_slice(&(body as u32).to_le_bytes());
    raw.resize(raw.len() + body, 0);
    raw
}

#[test]
fn an_lz4_size_no_data_file_has_is_refused_before_it_is_allocated() {
    // Within 255 times the body, which is all the size check said, yet over a quarter of a GiB.
    let claimed = (256u32 << 20) + 1;
    let raw = packed_map_claiming(claimed, claimed as usize / 255 + 1);

    match Decoded::load(&raw, FileType::Map, None) {
        Err(WolfError::Decrypt { what }) => assert!(what.contains("cannot be allocated"), "{what}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn an_lz4_size_no_save_has_is_refused_before_it_is_allocated() {
    let claimed = (256u32 << 20) + 1;
    let body = claimed as usize / 255 + 1;

    let mut raw = vec![0u8; 20];
    raw.extend_from_slice(&claimed.to_le_bytes());
    raw.extend_from_slice(&(body as u32).to_le_bytes());
    raw.resize(raw.len() + body, 0);
    // The cipher leaves the first ten bytes alone, and the seed comes from bytes 0, 1 and 5.
    let seed = fenriir::rng::gen_mt_seed([raw[0], raw[1], raw[5]]);
    v3_3::rng_decrypt(&mut raw, seed);

    match RawSave::parse(&raw) {
        Err(WolfError::Malformed { what, .. }) => assert!(what.contains("cannot be allocated"), "{what}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn extracting_lets_a_later_archive_replace_an_earlier_one_as_loading_does() {
    let dir = TempDir::new("overlap");
    let data = dir.path().join("Data");
    std::fs::create_dir_all(&data).unwrap();

    let key = key_for(0x13A).expect("a built-in key").key;
    let pack = |name: &[u8], bytes: &[u8]| {
        let mut builder = Builder::new(Generation::V8).key(key).crypt_version(0x13A);
        builder.insert(name, bytes.to_vec()).unwrap();
        builder.finish().unwrap()
    };
    // Both end up as `BasicData/CommonEvent.dat`; `Data.wolf` sorts after `BasicData.wolf`.
    std::fs::write(data.join("BasicData.wolf"), pack(b"CommonEvent.dat", b"old")).unwrap();
    std::fs::write(data.join("Data.wolf"), pack(b"BasicData/CommonEvent.dat", b"new")).unwrap();

    let game = Game::open(dir.path()).unwrap();
    let files = DataFiles::load(&game, &[]).unwrap();
    assert_eq!(files.raw().len(), 1);
    assert_eq!(files.raw()[0].2, b"new");

    let out = dir.path().join("out");
    assert_eq!(game.extract_all(&out, &[]).unwrap(), 1);
    assert_eq!(
        std::fs::read(out.join("BasicData").join("CommonEvent.dat")).unwrap(),
        b"new"
    );
}

#[test]
fn wolf_3_1_decrypts_key_block_and_rejects_truncated_header() {
    let idx = FileType::DataBase.seed_indices();
    let mut header = [0u8; 10];
    header[0] = 0x02;
    header[1] = 0x50;
    header[5] = 0x54;
    header[7] = 0x4B;
    header[idx[1]] = 0x11;
    header[idx[2]] = 0x22;
    let seeds = [header[idx[0]], header[idx[1]], header[idx[2]]];

    let mut body = vec![0u8; 20];
    body[5..9].copy_from_slice(&4u32.to_le_bytes()); // 4-byte project key block
    body[9] = 0xE3; // negative i8 -> sign-extended u16
    let expected_key = i16::from(0xE3u8 as i8) as u16;
    v2_0::encrypt(&mut body, seeds);

    let mut v31_enc = header.to_vec();
    v31_enc.extend_from_slice(&body);
    let dec_v31 = Decoded::load(&v31_enc, FileType::DataBase, None).unwrap();
    assert!(dec_v31.was_encrypted());
    assert!(dec_v31.is_utf8());
    assert_eq!(dec_v31.proj_key(), Some(expected_key));

    // Truncated key block size (has 0x50/0x54/0x4B but < 9 bytes)
    let mut short_v31 = vec![0u8; 8];
    short_v31[1] = 0x50;
    short_v31[5] = 0x54;
    short_v31[7] = 0x4B;
    assert!(matches!(
        Decoded::load(&short_v31, FileType::DataBase, None),
        Err(WolfError::Truncated { .. })
    ));
}

#[test]
fn plain_lz4_database_and_common_event_unpack() {
    // Plain 0x00-prefixed DataBase (0xC4) and CommonEvent (0x93 / 0xCC) LZ4-packed
    let payload = b"0123456789abcdef0123456789abcdef";
    let packed = lz4_flex::block::compress(payload);
    for (ft, ver) in [
        (FileType::DataBase, 0xC4u8),
        (FileType::CommonEvent, 0x93u8),
        (FileType::CommonEvent, 0xCCu8),
    ] {
        let mut buf = vec![0u8; 11];
        buf[10] = ver;
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        buf.extend_from_slice(&packed);
        let dec = Decoded::load(&buf, ft, None).unwrap();
        assert_eq!(&dec.bytes()[10..], payload);
        assert!(matches!(dec.encoding().steps().last(), Some(Step::Lz4 { .. })));
    }
}

#[test]
fn compressed_save_malformed_bad_lz4_and_bad_lead_byte() {
    let make_compressed = |decoded_len: u32, body: &[u8]| -> Vec<u8> {
        let mut raw = vec![0u8; 20];
        raw.extend_from_slice(&decoded_len.to_le_bytes());
        raw.extend_from_slice(&(body.len() as u32).to_le_bytes());
        raw.extend_from_slice(body);
        let seed = fenriir::rng::gen_mt_seed([raw[0], raw[1], raw[5]]);
        v3_3::rng_decrypt(&mut raw, seed);
        raw
    };

    // decoded_len > encoded_len * 255 -> Malformed
    assert!(matches!(
        RawSave::parse(&make_compressed(1000, &[0u8; 2])),
        Err(WolfError::Malformed { .. })
    ));

    // Corrupt LZ4 block -> Decrypt
    assert!(matches!(
        RawSave::parse(&make_compressed(16, &[0xFF, 0xFF, 0xFF, 0xFF])),
        Err(WolfError::Decrypt { .. })
    ));

    // Valid LZ4 but wrong lead byte -> BadMagic
    let bad_lead = lz4_flex::block::compress(&[0x00, 1, 2, 3, 4]);
    assert!(matches!(
        RawSave::parse(&make_compressed(5, &bad_lead)),
        Err(WolfError::BadMagic)
    ));
}

#[test]
fn save_grid_roundtrips_and_validates() {
    use fenriir::rpg::{
        coder::Sink,
        save::{parts::Grid, wire::Wire},
    };

    let grid = Grid {
        rows: 1,
        cols: 2,
        cells: Some(vec![1, 2, 3, 4, 5, 6]),
    };
    assert!(grid.validate(0x8E).is_ok());
    let mut sink = Sink::new(false);
    grid.write(&mut sink, 0x8E);
    let back = Grid::read(&mut Cursor::new(sink.as_slice(), false), 0x8E).unwrap();
    assert_eq!(back, grid);

    assert!(
        Grid {
            rows: 1,
            cols: 2,
            cells: Some(vec![1]),
        }
        .validate(0x8E)
        .is_err()
    );
    assert!(
        Grid {
            rows: 1,
            cols: 1,
            cells: Some(vec![u32::MAX, 0, 0]),
        }
        .validate(0x8E)
        .is_err()
    );

    let mut short_grid = Sink::new(false);
    short_grid.u32(10);
    short_grid.u32(10);
    short_grid.u32(0);
    assert!(matches!(
        Grid::read(&mut Cursor::new(short_grid.as_slice(), false), 0x8E),
        Err(WolfError::Truncated { .. })
    ));
}

#[test]
fn save_part5_roundtrips_with_items_and_flag() {
    use fenriir::rpg::{
        coder::Sink,
        save::{
            parts::{Part5, Part5Item},
            wire::Wire,
        },
    };

    let p5_items = Part5 {
        flags: 1,
        items: vec![Part5Item::default()],
    };
    assert!(p5_items.validate(0x8E).is_ok());
    let mut s5 = Sink::new(false);
    p5_items.write(&mut s5, 0x8E);
    assert_eq!(
        Part5::read(&mut Cursor::new(s5.as_slice(), false), 0x8E).unwrap(),
        p5_items
    );

    let p5_flag = Part5 {
        flags: 0x8000,
        items: vec![],
    };
    assert!(p5_flag.validate(0x8E).is_ok());
    let mut s5f = Sink::new(false);
    p5_flag.write(&mut s5f, 0x8E);
    assert_eq!(
        Part5::read(&mut Cursor::new(s5f.as_slice(), false), 0x8E).unwrap(),
        p5_flag
    );
}

#[test]
fn save_part7_roundtrips_and_validates_tags() {
    use fenriir::rpg::{
        coder::Sink,
        save::{
            parts::{Part7, Part7Item},
            wire::{List32, Wire},
        },
    };

    let p7 = Part7 {
        flag: 1,
        items: List32(vec![
            Part7Item::Small { tag: 0x10, value: 0x22 },
            Part7Item::Large {
                tag: 0xFA,
                value: 0x1234_5678,
            },
        ]),
    };
    assert!(p7.validate(0x8E).is_ok());
    let mut s7 = Sink::new(false);
    p7.write(&mut s7, 0x8E);
    assert_eq!(Part7::read(&mut Cursor::new(s7.as_slice(), false), 0x8E).unwrap(), p7);
    assert!(Part7Item::Small { tag: 0xFA, value: 0 }.validate(0x8E).is_err());
    assert!(Part7Item::Large { tag: 0x10, value: 0 }.validate(0x8E).is_err());
    assert!(
        Part7 {
            flag: 0,
            items: List32(vec![Part7Item::Small { tag: 1, value: 2 }])
        }
        .validate(0x8E)
        .is_err()
    );
}

#[test]
fn save_list32_rejects_negative_count() {
    use fenriir::rpg::{
        coder::Sink,
        save::wire::{List32, Wire},
    };

    let mut l32 = Sink::new(false);
    l32.u32(u32::MAX);
    assert!(matches!(
        List32::<u32>::read(&mut Cursor::new(l32.as_slice(), false), 0x8E),
        Err(WolfError::Malformed { .. })
    ));
}

#[test]
fn save_variable_type_and_database_roundtrip_and_reject_corrupt_counts() {
    use fenriir::rpg::{
        coder::Sink,
        save::{
            variables::{Row as VarRow, VariableDatabase, VariableType},
            wire::Wire,
        },
    };

    let vt = VariableType {
        marker: -2,
        data_id: 99,
        kinds: vec![0, 2000],
        rows: vec![VarRow {
            numbers: vec![42],
            strings: vec![fenriir::rpg::save::wire::Text32(bytes(b"hi"))],
        }],
    };
    assert!(vt.validate(0x8E).is_ok());
    assert_eq!(vt.values(0).count(), 2);
    let mut svt = Sink::new(false);
    vt.write(&mut svt, 0x8E);
    let vt_back = VariableType::read(&mut Cursor::new(svt.as_slice(), false), 0x8E).unwrap();
    assert_eq!(vt_back, vt);

    let mut bad_vt = Sink::new(false);
    bad_vt.u32(100);
    assert!(matches!(
        VariableType::read(&mut Cursor::new(bad_vt.as_slice(), false), 0x8E),
        Err(WolfError::Truncated { .. })
    ));

    let mut bad_vdb = Sink::new(false);
    bad_vdb.u8(0);
    bad_vdb.u32(u32::MAX);
    assert!(matches!(
        VariableDatabase::read(&mut Cursor::new(bad_vdb.as_slice(), false), 0x8E),
        Err(WolfError::Malformed { .. })
    ));
}

#[test]
fn common_events_modern_legacy_and_error_paths() {
    use fenriir::rpg::common_events::CommonEventTail;

    let mut ce = some_common_events();
    if let EventTail::Modern { extra, .. } = &mut ce.events[0].tail {
        *extra = Some(CommonEventTail {
            unknown10: bytes(b"extra"),
            unknown12: 77,
        });
    }
    let dumped = ce.dump();
    assert_eq!(CommonEvents::parse(&mut Cursor::new(&dumped, false)).unwrap(), ce);

    // TrailingBytes
    let mut trailing = dumped.clone();
    trailing.push(0xAA);
    assert!(matches!(
        CommonEvents::parse(&mut Cursor::new(&trailing, false)),
        Err(WolfError::TrailingBytes { remaining: 1 })
    ));

    // Bad tail indicator
    let mut bad_tail = dumped;
    let len = bad_tail.len();
    bad_tail[len - 2] = 0x55;
    assert!(CommonEvents::parse(&mut Cursor::new(&bad_tail, false)).is_err());

    // Legacy CommonEvents with Legacy tail and bad legacy terminator
    let legacy_ce = CommonEvents {
        is_utf8: false,
        legacy: true,
        version: 0xCC,
        terminator: ce.terminator,
        events: vec![a_common_event(
            0,
            EventTail::Legacy {
                unknown7: vec![1, 2, 3],
            },
        )],
    };
    let mut legacy_bytes = legacy_ce.dump();
    assert_eq!(
        CommonEvents::parse(&mut Cursor::new(&legacy_bytes, false)).unwrap(),
        legacy_ce
    );
    let last = legacy_bytes.len() - 2;
    legacy_bytes[last] = 0x77;
    assert!(matches!(
        CommonEvents::parse(&mut Cursor::new(&legacy_bytes, false)),
        Err(WolfError::Malformed { .. })
    ));
}

#[test]
fn database_edge_cases_slot_row_get_and_parse_errors() {
    use fenriir::rpg::database::{Slot, Value};

    let mut db = a_database();
    db.types[0].unknown1 = 100_000;
    db.types[0].unknown2 = Some(bytes(b"u2"));
    db.types[0].extra_index_info = vec![1000, 2000];
    db.types[0].fields_size = db.types[0].fields.len() as u32 + 2;

    let dat_bytes = db.dump_dat(false);
    let proj_bytes = db.dump_project();
    let parsed = Database::parse(
        &mut Cursor::new(&dat_bytes, false),
        &mut Cursor::new(&proj_bytes, false),
        false,
    )
    .unwrap();
    assert_eq!(parsed, db);

    // Field::slot and Row::get
    let f_int = Field {
        name: bytes(b"i"),
        index_info: 1000,
        ..db.types[0].fields[0].clone()
    };
    let f_str = Field {
        name: bytes(b"s"),
        index_info: 2000,
        ..db.types[0].fields[0].clone()
    };
    let f_unused = Field {
        name: bytes(b"u"),
        index_info: 0,
        ..db.types[0].fields[0].clone()
    };
    assert_eq!(f_int.slot(), Slot::Int(0));
    assert_eq!(f_str.slot(), Slot::Str(0));
    assert_eq!(f_unused.slot(), Slot::Unused);

    let row = &db.types[0].rows[0];
    assert!(matches!(row.get(&f_int), Some(Value::Int(_))));
    assert!(row.get(&f_unused).is_none());
    let f_oob = Field {
        name: bytes(b"oob"),
        index_info: 1999,
        ..db.types[0].fields[0].clone()
    };
    assert_eq!(row.get(&f_oob), None);

    // TrailingBytes in project
    let mut bad_proj = proj_bytes.clone();
    bad_proj.push(0);
    assert!(matches!(
        Database::parse(
            &mut Cursor::new(&dat_bytes, false),
            &mut Cursor::new(&bad_proj, false),
            false,
        ),
        Err(WolfError::TrailingBytes { remaining: 1 })
    ));

    // Trailing version byte mismatch & TrailingBytes in dat
    let mut bad_ver = dat_bytes.clone();
    let last = bad_ver.len() - 1;
    bad_ver[last] ^= 0xFF;
    assert!(matches!(
        Database::parse(
            &mut Cursor::new(&bad_ver, false),
            &mut Cursor::new(&proj_bytes, false),
            false,
        ),
        Err(WolfError::Malformed { .. })
    ));

    let mut bad_dat_trail = dat_bytes.clone();
    bad_dat_trail.push(0);
    assert!(matches!(
        Database::parse(
            &mut Cursor::new(&bad_dat_trail, false),
            &mut Cursor::new(&proj_bytes, false),
            false,
        ),
        Err(WolfError::TrailingBytes { remaining: 1 })
    ));
}

#[test]
fn map_v35_no_tiles_validate_and_errors() {
    use fenriir::rpg::command::{MoveRoute, RouteCommand};

    // Wolf 3.5 UTF-8 map with no tiles (-1), custom layers=4, RouteCommand, page_transfer
    let mut map = a_map(false);
    map.is_utf8 = true;
    map.version = 0x67;
    map.unknown4 = Some(12);
    map.layers = 4;
    map.tiles = Bytes::default();
    map.events[0].pages[0].route = vec![RouteCommand {
        id: 1,
        args: vec![2, 3],
    }];
    for ev in &mut map.events {
        for p in &mut ev.pages {
            p.features = 4;
            p.page_transfer = Some(1);
        }
    }

    map.validate().unwrap();
    let dumped = map.dump();
    let parsed = Map::parse(&mut Cursor::new(&dumped, true)).unwrap();
    assert_eq!(parsed, map);

    // Non-v35 map with layers != 3 fails validate
    let mut bad_layers = a_map(false);
    bad_layers.layers = 4;
    assert!(bad_layers.validate().is_err());

    // Bad map terminator & TrailingBytes
    let mut bad_term = dumped.clone();
    let len = bad_term.len();
    bad_term[len - 1] = 0x99;
    assert!(matches!(
        Map::parse(&mut Cursor::new(&bad_term, true)),
        Err(WolfError::Malformed { .. })
    ));

    let mut trailing = dumped.clone();
    trailing.push(0xAA);
    assert!(matches!(
        Map::parse(&mut Cursor::new(&trailing, true)),
        Err(WolfError::TrailingBytes { remaining: 1 })
    ));

    // Command with MoveRoute in map event
    let mut move_map = a_map(false);
    move_map.events[0].pages[0].commands.push(Command {
        kind: CommandKind::Move,
        args: vec![1],
        string_args: vec![],
        indent: 0,
        move_route: Some(MoveRoute {
            unknown: bytes(&[1, 2, 3, 4, 5]),
            flags: 0,
            route: vec![RouteCommand { id: 9, args: vec![] }],
        }),
        terminator: 0,
        v35_unknown: Bytes::default(),
    });
    assert!(move_map.validate().is_ok());
}

#[test]
fn game_dat_string_count_14_and_validate() {
    use fenriir::rpg::coder::Sink;

    let mut sink = Sink::new(true);
    sink.write_magic(&fenriir::rpg::game_dat::MAGIC);
    sink.write_byte_array(&[1, 2]); // unknown1
    sink.u32(14); // string_count = 14
    for s in [
        b"Title".as_slice(),
        b"Magic",
        b"Key",
        b"Font",
        b"Sub1",
        b"Sub2",
        b"Sub3",
        b"PC",
        b"TitlePlus",
        b"Road",
        b"Gauge",
        b"Start",
        b"TitleMsg",
        b"Str14",
    ] {
        sink.write_str(s);
    }
    sink.u32(100); // file_size
    sink.u32(200); // unknown_size
    sink.u32(1); // word_count
    sink.bytes(&[0x12, 0x34]); // unknown_word_data
    sink.u32(0); // int_offset1
    sink.u32(0); // int_offset2

    let gd = GameDat::parse(&mut Cursor::new(sink.as_slice(), true), false).unwrap();
    assert_eq!(gd.string_count, 14);
    assert_eq!(gd.unknown_string14.as_ref().unwrap().as_slice(), b"Str14");
    assert!(gd.validate().is_ok());
    assert_eq!(
        GameDat::parse(&mut Cursor::new(&gd.dump(false), true), false).unwrap(),
        gd
    );

    // validate rejects mismatched string_count / odd unknown_word_data
    let mut bad1 = gd.clone();
    bad1.title_plus = None;
    assert!(bad1.validate().is_err());

    let mut bad2 = gd.clone();
    bad2.unknown_word_data = bytes(&[1, 2, 3]);
    assert!(bad2.validate().is_err());
}

#[test]
#[allow(clippy::items_after_statements)]
fn decoded_check_payload_and_map_unknown4_and_list16_clamp_and_legacy_key() {
    use fenriir::rpg::{
        coder::Sink,
        save::wire::{List16, Wire},
    };

    // 1. Map::validate checks unknown4 against v35.
    let mut map = a_map(false);
    map.unknown4 = Some(7);
    assert!(map.validate().is_err());
    map.unknown4 = None;
    assert!(map.validate().is_ok());

    // 2. Decoded::check_payload rejects a payload starting with magic when was_encrypted is true.
    let body = a_map(true).dump();
    let raw = wolf2_encrypt(&map_headers()[0], &body);
    let decoded = Decoded::load(&raw, FileType::Map, None).unwrap();
    assert!(decoded.was_encrypted());
    assert!(decoded.check_payload(&map.dump()).is_err());
    assert!(decoded.check_payload(&body).is_ok());

    // 3. List16::write clamps signed count to i16::MAX so List16::read can read it back.
    let big = List16(vec![0u8; 0x8001]);
    let mut sink = Sink::new(false);
    big.write(&mut sink, 0);
    let read_back = List16::<u8>::read(&mut Cursor::new(sink.as_slice(), false), 0).unwrap();
    assert_eq!(read_back.0.len(), 0x7FFF);

    // 4. Pre-v2 LEGACY_KEY (all-0xFF) fallback opens a v5 archive XORed with 0xFF.
    use fenriir::dxa::builder::Options;
    let mut builder = Builder::new(Generation::V5)
        .options(Options {
            press: false,
            always_huffman: false,
            ..Options::wolf()
        })
        .key(b"");
    builder.insert(b"a.txt", b"legacy".to_vec()).unwrap();
    let mut v5 = builder.finish().unwrap();
    let old_key = fenriir::dxa::key::create_v5(b"");
    let legacy = [0xFFu8; 12];
    let head_size = Generation::V5.head_size();
    let table_at = head_size + 8;
    let (head, rest) = v5.split_at_mut(head_size);
    let (data, table) = rest.split_at_mut(table_at - head_size);
    // DXA v5 XORs header at 0, file data at file_size (6), and table at table_at.
    for (slice, offset) in [(head, 0u64), (data, 6u64), (table, table_at as u64)] {
        fenriir::dxa::key::apply(slice, &old_key, offset);
        fenriir::dxa::key::apply(slice, &legacy, offset);
    }
    let opened = Archive::open(&v5, b"unrelated-key").unwrap();
    assert_eq!(opened.entries()[0].path, b"a.txt");
    assert_eq!(opened.read(&opened.entries()[0]).unwrap(), b"legacy");

    // 5. fix_pro35_descriptions strips ASCII control bytes while keeping CR/LF.
    let mut ce = some_common_events();
    ce.events[0].description = bytes(b"\x01hello\x07\r\nworld\x1F");
    ce.fix_pro35_descriptions();
    assert_eq!(ce.events[0].description.as_slice(), b"hello\r\nworld");

    let mut db = a_database();
    db.types[0].description = bytes(b"\x02alpha\n\x03beta\x00");
    db.fix_pro35_descriptions();
    assert_eq!(db.types[0].description.as_slice(), b"alpha\nbeta");
}

#[test]
fn inserting_a_name_given_by_rename_does_not_duplicate_it() {
    let mut builder = Builder::new(Generation::V8).key(b"k");
    builder.insert(b"a.txt", vec![1]).unwrap();
    let Some(Node::File(file)) = builder.node_mut(b"a.txt") else {
        panic!("a.txt is missing");
    };
    file.name = b"b.txt".to_vec();
    builder.insert(b"b.txt", vec![2]).unwrap();
    assert_eq!(builder.root.children.len(), 1);
}

#[test]
fn renames_in_a_directory_are_seen_after_other_inserts_and_meta_calls() {
    let mut builder = Builder::new(Generation::V8).key(b"k");
    for name in ["d/a.txt", "d/b.txt", "d/c.txt"] {
        builder.insert(name.as_bytes(), vec![1]).unwrap();
        assert!(builder.node_mut(name.as_bytes()).is_some());
    }
    let Some(Node::File(file)) = builder.node_mut(b"d/a.txt") else {
        panic!("d/a.txt is missing");
    };
    file.name = b"z.txt".to_vec();
    // The old name is free again and the new one is taken.
    builder.insert(b"D/Z.TXT", vec![2]).unwrap();
    builder.insert(b"d/a.txt", vec![3]).unwrap();
    let Some(Node::Dir(dir)) = builder.root.children.first() else {
        panic!("d is missing");
    };
    assert_eq!(dir.children.len(), 4);
}

#[test]
fn a_seed_index_outside_the_header_is_refused() {
    let mut data = [0; 64];
    let mut state = RngData::new();
    assert!(v3_3::init(&mut data, [10, 0, 0]).is_none());
    assert!(v3_3::decrypt(&mut data, &mut state, [0, 99, 0]).is_none());
    assert!(v3_3::encrypt(&mut data, &mut state, [0, 0, 99]).is_none());
}

/// An LZ stream declaring more than its archive does is refused before it is decoded.
#[test]
fn an_oversized_lz_declaration_is_refused_up_front() {
    let options = Options {
        huffman_encode_kb: 0,
        no_key: true,
        ..Options::wolf()
    };
    let mut builder = Builder::new(Generation::V8).options(options);
    builder.insert(b"a.txt", vec![7; 4096]).unwrap();
    let bytes = builder.finish().unwrap();

    let archive = Archive::open(&bytes, b"").unwrap();
    let entry = &archive.entries()[0];
    let at = (archive.data_start() + entry.head().data_address) as usize;
    let mut file = bytes.clone();
    file[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let damaged = Archive::open(&file, b"").unwrap();
    assert_eq!(
        damaged.read(&damaged.entries()[0]),
        Err(DxaError::Corrupt {
            what: "file decoded to the wrong length"
        })
    );

    let table = archive.head().name_table_start as usize;
    let block = huffman::decode(&bytes[table..]).unwrap();

    // The size of the second file-table entry, after the root's: 2 GiB, past what is decompressed.
    let mut tables = lzss::decode(&block).unwrap();
    let size_at = archive.head().file_table_start as usize + 72 + 48;
    tables[size_at..size_at + 8].copy_from_slice(&(1u64 << 31).to_le_bytes());
    let mut huge = bytes[..table].to_vec();
    huge.extend(huffman::encode(&lzss::encode(&tables, false)));
    let huge = Archive::open(&huge, b"").unwrap();
    assert_eq!(
        huge.read(&huge.entries()[0]),
        Err(DxaError::Corrupt {
            what: "compressed file too large"
        })
    );

    let mut block = block;
    block[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut header = bytes[..table].to_vec();
    header.extend(huffman::encode(&block));
    assert_eq!(
        Archive::open(&header, b"").err(),
        Some(DxaError::Corrupt {
            what: "header block size"
        })
    );
}
