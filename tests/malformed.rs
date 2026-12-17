#![cfg(feature = "std")]

use fenriir::{
    crypt::{keystream, protkey},
    dxa::{
        Archive,
        builder::{Builder, Options},
        detect::key_for,
        header::{self, Generation},
        huffman, lzss,
    },
    error::{DxaError, WolfError},
    pro::{self, unprotect},
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Decoded, FileType},
        database::Database,
        map::Map,
        save::{parts::Grid, variables::VariableDatabase, wire::Wire},
    },
};

/// An LZSS stream header claiming 4 GiB of output from a few bytes used to be a 4 GiB allocation.
#[test]
fn lzss_does_not_trust_its_declared_size() {
    let mut stream = Vec::new();
    stream.extend_from_slice(&0xFFFF_FFF0u32.to_le_bytes()); // decompressed size
    stream.extend_from_slice(&12u32.to_le_bytes()); // total size
    stream.extend_from_slice(&[0, 1, 2]);
    assert!(lzss::decode(&stream).is_err());
}

/// An LZ4-packed file claiming gigabytes from a few bytes likewise.
#[test]
fn lz4_layer_does_not_trust_its_declared_size() {
    // A Wolf 3.5 map: 20 bytes of crypt header, a version byte >= 0x65 at 20, then LZ4 after 25.
    let mut file = vec![0u8; 25];
    file[20] = 0x65;
    file.extend_from_slice(&0xFFFF_FF00u32.to_le_bytes()); // decoded size
    file.extend_from_slice(&4u32.to_le_bytes()); // encoded size
    file.extend_from_slice(&[0, 0, 0, 0]);
    // Whatever it decides about this, it has to decide without allocating 4 GiB.
    assert!(Decoded::load(&file, FileType::Map, None).is_err());
}

/// A map claiming `u32::MAX` events used to `Vec::with_capacity` them.
#[test]
fn map_does_not_trust_its_event_count() {
    let map = Map {
        is_utf8: false,
        legacy: false,
        version: 0x64,
        unknown2: 0,
        unknown3: Bytes::from(b"x".to_vec()),
        tileset_id: 0,
        width: 3,
        height: 2,
        unknown4: None,
        layers: 3,
        tiles: Bytes::from(vec![0u8; 3 * 2 * 3 * 4]),
        events: Vec::new(),
    };

    // width, height, then the event count: the only place three, two, zero follow one another.
    let mut dumped = map.dump();
    let at = dumped
        .windows(12)
        .position(|window| window == [3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0])
        .expect("the dimensions are in the dump");
    dumped[at + 8..at + 12].copy_from_slice(&u32::MAX.to_le_bytes());

    assert!(Map::parse(&mut Cursor::new(&dumped, false)).is_err());
}

/// `rows * cols * 3` used to overflow a `u64`.
#[test]
fn save_grid_does_not_overflow() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 16]);
    assert!(Grid::read(&mut Cursor::new(&bytes, false), 0).is_err());
}

/// The key recovery indexed straight into files too short to hold their own seed bytes.
#[test]
fn pro_functions_reject_short_files() {
    for len in 0..64 {
        let mut file = vec![0xA5u8; len];
        assert!(pro::dxarc_key(&mut file.clone()).is_err(), "dxarc_key len={len}");
        assert!(
            pro::protection_key(&mut file.clone()).is_err(),
            "protection_key len={len}"
        );
        for kind in [
            unprotect::Kind::GameDat,
            unprotect::Kind::CommonEvent,
            unprotect::Kind::Other,
        ] {
            assert!(unprotect::v1_dat(&mut file.clone(), kind).is_err(), "v1_dat len={len}");
        }
        assert!(
            unprotect::game_dat_update_size(&mut file, 0).is_err(),
            "game_dat_update_size len={len}"
        );
    }
}

/// A Wolf-encrypted archive cut anywhere - including to between 64 and 127 bytes, where the body
/// range `[64, len - 64)` is empty - has to open or fail, not panic.
#[test]
fn truncated_wolf_encrypted_archives_do_not_panic() {
    for crypt_version in [0x12C, 0x14B, 0x15E] {
        let key = key_for(crypt_version).expect("a built-in key").key;

        let mut builder = Builder::new(Generation::V8).key(key).crypt_version(crypt_version);
        for len in [0usize, 1, 16, 64, 1000, 4097] {
            builder
                .insert(
                    format!("noise/{len}.bin").as_bytes(),
                    (0..len).map(|i| (i * 31) as u8).collect(),
                )
                .expect("inserting");
        }
        let bytes = builder.finish().expect("building");

        // Each cut decrypts the archive again, too slow under Miri for every length.
        let step = if cfg!(miri) { 37 } else { 1 };
        for len in (0..bytes.len().min(700)).step_by(step).chain([bytes.len() - 1]) {
            let opened = Archive::open(&bytes[..len], key);
            if len == 0 {
                assert!(opened.is_err(), "empty slice must not open as an archive");
            } else if let Ok(archive) = opened {
                for entry in archive.entries() {
                    let _ = archive.read(entry);
                }
            }
        }
    }
}

/// A v8 archive holding `a/x`, with its tables stored flat so a test can edit them. Returns the
/// bytes and where the file table starts.
fn flat_archive() -> (Vec<u8>, usize) {
    let mut builder = Builder::new(Generation::V8).options(Options {
        press: false,
        no_key: true,
        huffman_encode_kb: 0,
        ..Options::wolf()
    });
    builder.insert(b"a/x", vec![1, 2, 3, 4]).expect("inserting");
    let bytes = builder.finish().expect("building");

    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    let files = word(16) + word(24);
    (bytes, files)
}

/// A directory that is its own child used to be walked a million times, with an ever longer path.
#[test]
fn a_directory_that_contains_itself_is_refused_at_once() {
    let (mut bytes, files) = flat_archive();
    // The second file head is `a`; its data address names a directory record, here the root's.
    bytes[files + 72 + 40..files + 72 + 48].fill(0);

    assert!(matches!(Archive::open(&bytes, b"key"), Err(DxaError::Corrupt { .. })));
}

/// Offsets near the end of the address space used to overflow.
#[test]
fn huge_offsets_are_errors() {
    let (good, files) = flat_archive();
    // The third file head is `x`: its name address, then its data address.
    for field in [0, 40] {
        let mut bytes = good.clone();
        bytes[files + 2 * 72 + field..][..8].fill(0xFF);
        bytes[files + 2 * 72 + field] = 0xFE;

        if let Ok(archive) = Archive::open(&bytes, b"key") {
            assert!(archive.read(&archive.entries()[0]).is_err(), "field {field}");
        }
    }
}

/// A split-Huffman file allocates its declared size, which used to happen before the archive was
/// known to hold that much.
#[test]
fn a_split_huffman_file_does_not_trust_its_declared_size() {
    let mut builder = Builder::new(Generation::V8).options(Options {
        no_key: true,
        huffman_encode_kb: 1,
        ..Options::wolf()
    });
    // Incompressible and a `.png`, so it is Huffman-coded at both ends and not LZ-pressed.
    let noise: Vec<u8> = (0..8192u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    builder.insert(b"big.png", noise).expect("inserting");
    let mut bytes = builder.finish().expect("building");

    // Store the tables flat, so the size can be edited, and say so in the flags.
    let word = |bytes: &[u8], at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
    let tables = word(&bytes, 16);
    let block = lzss::decode(&huffman::decode(&bytes[tables..]).unwrap()).unwrap();
    bytes.truncate(tables);
    bytes.extend_from_slice(&block);
    bytes[44] |= header::FLAG_NO_HEAD_PRESS as u8;

    let size_at = tables + word(&bytes, 24) + 72 + 48;
    assert_eq!(word(&bytes, size_at), 8192);
    bytes[size_at..size_at + 8].copy_from_slice(&(1u64 << 60).to_le_bytes());

    let archive = Archive::open(&bytes, b"").expect("opening");
    let entry = &archive.entries()[0];
    assert!(entry.head().huff_press_data_size.is_some() && entry.head().press_data_size.is_none());
    assert!(matches!(archive.read(entry), Err(DxaError::Truncated { .. })));
}

/// An empty key used to divide by zero while salting the Wolf layer.
#[test]
fn an_empty_key_is_an_error_where_the_wolf_layer_needs_one() {
    let mut header = vec![0u8; 64];
    header[..4].copy_from_slice(&[b'D', b'X', 8, 0]);
    header[46..48].copy_from_slice(&0x14Bu16.to_le_bytes());
    assert!(matches!(
        Archive::open(&header, b""),
        Err(DxaError::Undecryptable { .. })
    ));

    // Enough incompressible bytes to reach the layer, which wants a body of 0x400 or more.
    let mut builder = Builder::new(Generation::V8).crypt_version(0x14B);
    let noise: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    builder.insert(b"noise.png", noise).expect("inserting");
    assert!(matches!(builder.finish(), Err(DxaError::Undecryptable { .. })));
}

/// Both of these add a counter to a byte, which wraps as it does in the original.
#[test]
fn key_salts_wrap_rather_than_overflow() {
    assert_eq!(protkey::find_key(&[0xFF; 128]), None);
    assert_eq!(keystream::calc_salt(&[0xFF])[1], 0);
}

/// Types with no fields take eight bytes each and could claim 65536 rows apiece.
#[test]
fn a_save_does_not_trust_its_empty_rows() {
    let mut data = vec![0u8];
    data.extend_from_slice(&3u32.to_le_bytes()); // types
    for _ in 0..3 {
        data.extend_from_slice(&0u32.to_le_bytes()); // no fields
        data.extend_from_slice(&0x8000u32.to_le_bytes()); // rows
    }
    assert!(VariableDatabase::read(&mut Cursor::new(&data, false), 0x8E).is_err());
}

/// An LZ4 block shorter than the size declared for it used to be padded with zeros.
#[test]
fn lz4_output_shorter_than_declared_is_an_error() {
    let mut file = vec![0u8; 25];
    file[20] = 0x65;
    file.extend_from_slice(&8u32.to_le_bytes()); // decoded size
    file.extend_from_slice(&5u32.to_le_bytes()); // encoded size
    file.extend_from_slice(&[0x40, 1, 2, 3, 4]); // four literals

    assert!(matches!(
        Decoded::load(&file, FileType::Map, None),
        Err(WolfError::Decrypt { .. })
    ));
}

#[test]
fn split_huffman_archive_read_roundtrips_and_rejects_mismatched_lengths() {
    let mut builder = Builder::new(Generation::V8).options(Options {
        no_key: true,
        huffman_encode_kb: 1,
        ..Options::wolf()
    });
    let noise: Vec<u8> = (0..5000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    builder.insert(b"pic.png", noise.clone()).unwrap();
    let bytes = builder.finish().unwrap();

    let archive = Archive::open(&bytes, b"").unwrap();
    let entry = &archive.entries()[0];
    assert_eq!(archive.read(entry).unwrap(), noise);

    // Corrupt declared data_size so split-Huffman decoded length != split * 2
    let mut bad = bytes.clone();
    let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let tables = word(&bad, 16);
    let block = lzss::decode(&huffman::decode(&bad[tables..]).unwrap()).unwrap();
    bad.truncate(tables);
    bad.extend_from_slice(&block);
    bad[44] |= header::FLAG_NO_HEAD_PRESS as u8;
    // Set data_size to 100 (<= split * 2) while huff_press_data_size decodes to 2048
    let size_at = tables + word(&bad, 24) + 72 + 48;
    bad[size_at..size_at + 8].copy_from_slice(&100u64.to_le_bytes());

    let bad_archive = Archive::open(&bad, b"").unwrap();
    assert!(matches!(
        bad_archive.read(&bad_archive.entries()[0]),
        Err(DxaError::Corrupt { .. })
    ));
}

#[test]
fn archive_open_rejects_corrupt_table_offsets() {
    let (mut bytes, _) = flat_archive();
    // Corrupt file_table_start past header block
    bytes[24..32].copy_from_slice(&(999_999u64).to_le_bytes());
    assert!(matches!(Archive::open(&bytes, b""), Err(DxaError::Corrupt { .. })));

    // Corrupt dir_table_start past header block
    let (mut bytes, _) = flat_archive();
    bytes[32..40].copy_from_slice(&(999_999u64).to_le_bytes());
    assert!(matches!(Archive::open(&bytes, b""), Err(DxaError::Corrupt { .. })));
}

#[test]
fn builder_insert_rejects_overlong_path() {
    // Path > MAX_PATH (4096) rejected by Builder::insert
    let mut long_builder = Builder::new(Generation::V8).options(Options {
        press: false,
        no_key: true,
        ..Options::wolf()
    });
    let long_name = vec![b'a'; 4200];
    assert!(matches!(
        long_builder.insert(&long_name, vec![1, 2]),
        Err(DxaError::Invalid { .. })
    ));
}

#[test]
fn builder_insert_rejects_excessive_directory_depth() {
    // Directory tree too deep (> MAX_DEPTH = 256) rejected by Builder::insert
    let mut deep_builder = Builder::new(Generation::V8).options(Options {
        press: false,
        no_key: true,
        ..Options::wolf()
    });
    let mut deep_path = Vec::new();
    for _ in 0..260 {
        deep_path.extend_from_slice(b"d/");
    }
    deep_path.push(b'f');
    assert!(matches!(
        deep_builder.insert(&deep_path, vec![1]),
        Err(DxaError::Invalid { .. })
    ));
}

#[test]
fn archive_read_uses_declared_data_size_on_uncompressed_entry() {
    // File decoded to wrong length: corrupt press_data_size or data_size on uncompressed file
    let (mut bytes, files) = flat_archive();
    let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let size_at = word(&bytes, 16) + files - word(&bytes, 16) + 2 * 72 + 48;
    bytes[size_at..size_at + 8].copy_from_slice(&2u64.to_le_bytes());
    let arch = Archive::open(&bytes, b"").unwrap();
    assert_eq!(arch.read(&arch.entries()[0]).unwrap().len(), 2);
}

#[test]
fn builder_finish_rejects_truncated_wolf_archive_body() {
    // Truncated archive to encrypt_wolf_archive (body < 0x400)
    let mut tiny_wolf = Builder::new(Generation::V8).crypt_version(0x14B).key(b"key");
    tiny_wolf.insert(b"a.txt", vec![1, 2, 3]).unwrap();
    assert!(matches!(tiny_wolf.finish(), Err(DxaError::Truncated { .. })));
}

/// Rebuilding used to match files by name and data address, and name directories after the record
/// they point back at: archives that repeat either came back with files added, renamed or swapped.
#[test]
fn rebuild_keeps_the_files_open_found() {
    for archive in [
        &include_bytes!("../fuzz/seeds/rebuild-extra-entry.dxa")[..],
        include_bytes!("../fuzz/seeds/rebuild-lost-path.dxa"),
        include_bytes!("../fuzz/seeds/rebuild-wrong-contents.dxa"),
    ] {
        let original = Archive::open(archive, b"fenriir-v5-test-key").unwrap();
        let packed = original.rebuild().unwrap().finish().unwrap();
        let rebuilt = Archive::open(&packed, b"fenriir-v5-test-key").unwrap();

        let files = |archive: &Archive<'_>| {
            let mut files: Vec<_> = archive
                .entries()
                .iter()
                .map(|entry| (entry.path.clone(), archive.read(entry).unwrap()))
                .collect();
            files.sort();
            files
        };
        assert_eq!(files(&rebuilt), files(&original));
    }

    // A nameless file is what the builder writes padding as, so it could not survive a rebuild.
    assert!(matches!(
        Archive::open(
            include_bytes!("../fuzz/seeds/rebuild-nameless-file.dxa"),
            b"fenriir-v5-test-key"
        ),
        Err(DxaError::Corrupt { .. })
    ));
}

/// A database declaring more fields than `validate` allows used to read, and then its own JSON
/// would not write back. The fuzz input is the `.dat`, the `.project`, then the `.dat`'s length.
#[test]
fn a_database_that_reads_writes_back() {
    let input = include_bytes!("../fuzz/seeds/database-declared-fields.pair");
    let (files, len) = input.split_at(input.len() - 2);
    let (dat, project) = files.split_at(usize::from(u16::from_le_bytes([len[0], len[1]])).min(files.len()));

    let dat = Decoded::load(dat, FileType::DataBase, None).unwrap();
    let project = Decoded::load(project, FileType::Project, dat.proj_key()).unwrap();
    match Database::parse(&mut dat.cursor(), &mut project.cursor(), dat.was_encrypted()) {
        Ok(database) => database.validate().unwrap(),
        Err(err) => assert!(matches!(err, WolfError::Malformed { .. }), "{err}"),
    }
}

#[test]
fn pro_cc2_carrier_shorter_than_header_is_rejected() {
    let mut short = [0xF1u8; 10];
    assert!(matches!(
        pro::dxarc_key(&mut short),
        Err(fenriir::error::ProError::CarrierTooSmall)
    ));
}

#[test]
fn lz4_compress_bound_returns_zero_on_overflow() {
    assert_eq!(fenriir::rpg::lz4::compress_bound(usize::MAX), 0);
}

#[test]
fn wolf_v31_truncated_key_block_is_rejected() {
    // 0x00 indicator + Wolf 3.1 marker bytes at [1]=0x50, [5]=0x54, [7]=0x4B.
    let mut bad_zero = vec![0x00, 0x50, 0, 0, 0, 0x54, 0, 0x4B, 0];
    // size == 0 at offset 5 (Note: 5..9 is [0x54, 0, 0x4B, 0] -> huge size > len).
    assert!(matches!(
        Decoded::load(&bad_zero, FileType::TileSetData, None),
        Err(WolfError::Truncated { .. })
    ));

    // Also test a size that overflows or runs past EOF.
    bad_zero.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        Decoded::load(&bad_zero, FileType::TileSetData, None),
        Err(WolfError::Truncated { .. })
    ));
}

#[test]
fn short_v2_0_encoding_header_errors_instead_of_panicking() {
    use fenriir::rpg::{
        coder::{Encoding, Step},
        encoder::DataFile,
    };

    let enc = Encoding::from_steps(vec![Step::V2_0 {
        header: Vec::new(),
        seed_indices: [0, 3, 9],
    }]);
    let file = DataFile::new(b"payload".to_vec(), enc);
    assert!(matches!(file.finish(), Err(WolfError::Truncated { .. })));
}

#[test]
fn dxa_v1_rebuild_stays_uncompressed_and_reads_back() {
    let payload = vec![b'A'; 512];

    // Build a raw v1 archive by hand (version=1, 24-byte header, 40-byte FileHead, no press_data_size).
    let mut v1 = Vec::new();
    let name_table: Vec<u8> = {
        let mut t = Vec::new();
        // root dir name (empty): len=0, parity=0, 4-byte NUL
        t.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
        // file name "a.txt": len=2 (8 bytes padded)
        t.extend_from_slice(&2u16.to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(b"A.TXT\0\0\0");
        t.extend_from_slice(b"a.txt\0\0\0");
        t
    };
    let file_table: Vec<u8> = {
        let mut t = Vec::new();
        // Dir entry (40 bytes): name_addr=0, attr=0x10, time=24B, data_addr=0, data_size=0
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&0x10u32.to_le_bytes());
        t.extend_from_slice(&[0u8; 24]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&0u32.to_le_bytes());
        // File entry (40 bytes): name_addr=8, attr=0x20, time=24B, data_addr=0, data_size=512
        t.extend_from_slice(&8u32.to_le_bytes());
        t.extend_from_slice(&0x20u32.to_le_bytes());
        t.extend_from_slice(&[0u8; 24]);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        t
    };
    let dir_table: Vec<u8> = {
        let mut t = Vec::new();
        t.extend_from_slice(&0u32.to_le_bytes()); // dir_addr
        t.extend_from_slice(&u32::MAX.to_le_bytes()); // parent
        t.extend_from_slice(&1u32.to_le_bytes()); // file_num
        t.extend_from_slice(&40u32.to_le_bytes()); // file_head_addr
        t
    };
    let head_size = (name_table.len() + file_table.len() + dir_table.len()) as u32;
    let data_start = 24u32;
    let head_start = data_start + payload.len() as u32;
    v1.extend_from_slice(b"DX");
    v1.extend_from_slice(&1u16.to_le_bytes()); // version 1
    v1.extend_from_slice(&head_size.to_le_bytes());
    v1.extend_from_slice(&data_start.to_le_bytes());
    v1.extend_from_slice(&head_start.to_le_bytes());
    v1.extend_from_slice(&(name_table.len() as u32).to_le_bytes());
    v1.extend_from_slice(&((name_table.len() + file_table.len()) as u32).to_le_bytes());
    v1.extend_from_slice(&payload);
    v1.extend_from_slice(&name_table);
    v1.extend_from_slice(&file_table);
    v1.extend_from_slice(&dir_table);

    // DXA v1-v4 XOR at file offset with the 12-byte key derived from the key string.
    let key = fenriir::dxa::key::create_v5(b"");
    fenriir::dxa::key::apply(&mut v1, &key, 0);

    let opened = Archive::open(&v1, b"").unwrap();
    assert_eq!(opened.version(), 1);
    assert_eq!(opened.read(&opened.entries()[0]).unwrap(), payload);

    let rebuilt = opened
        .rebuild()
        .unwrap()
        .options(Options {
            press: true,
            ..Options::wolf()
        })
        .finish()
        .unwrap();
    let reopened = Archive::open(&rebuilt, b"").unwrap();
    assert_eq!(reopened.read(&reopened.entries()[0]).unwrap(), payload);
}

#[test]
fn common_event_by_name_displayed_text_handles_two_and_three_strings() {
    use fenriir::rpg::command::{Command, CommandKind};

    let mut cmd = Command {
        kind: CommandKind::CommonEventByName,
        indent: 0,
        args: Vec::new(),
        string_args: vec![Bytes::borrowed(b"ev"), Bytes::borrowed(b"arg1")],
        move_route: None,
        terminator: 0,
        v35_unknown: Bytes::default(),
    };
    assert_eq!(cmd.displayed_text(), vec![b"arg1".as_slice()]);
    assert_eq!(cmd.displayed_text_mut().len(), 1);

    cmd.string_args.push(Bytes::borrowed(b"arg2"));
    assert_eq!(cmd.displayed_text(), vec![b"arg1".as_slice(), b"arg2".as_slice()]);
    assert_eq!(cmd.displayed_text_mut().len(), 2);
}

#[test]
fn plain_utf8_files_report_is_utf8_and_sysdatabasebasic_project_is_ignored() {
    assert_eq!(fenriir::game::classify("BasicData/SysDataBaseBasic.project"), None);

    let map = Map {
        is_utf8: true,
        legacy: false,
        version: 0x64,
        unknown2: 0,
        unknown3: Bytes::borrowed(b""),
        tileset_id: 0,
        width: 1,
        height: 1,
        unknown4: None,
        layers: 3,
        tiles: Bytes::borrowed(&[]),
        events: Vec::new(),
    };
    map.validate().unwrap();
    let bytes = map.dump();
    let decoded = Decoded::load(&bytes, FileType::Map, None).unwrap();
    assert!(decoded.is_utf8());

    // legacy + is_utf8 is rejected.
    let mut bad_map = map;
    bad_map.legacy = true;
    assert!(bad_map.validate().is_err());
}

#[test]
fn chacha20_apply_at_carries_counter_into_state13() {
    use fenriir::crypt::chacha20::Cipher;

    let key = [0x42u8; 32];
    let nonce = [0x11u8; 12];
    // Position at block u32::MAX (since initial counter is 1, adding u32::MAX wraps state[12] to 0 and carries 1 into state[13]).
    let pos = u64::from(u32::MAX) * 64;
    let mut buf1 = [0u8; 64];
    Cipher::new(&key, &nonce).apply_at(pos, &mut buf1);

    // Compare against applying at pos - 64 for 128 bytes (second block crosses the wrap via block_next).
    let mut buf2 = [0u8; 128];
    Cipher::new(&key, &nonce).apply_at(pos - 64, &mut buf2);
    assert_eq!(&buf1[..], &buf2[64..]);
}

#[test]
fn parse_rejects_legacy_utf8_map_and_common_events() {
    use fenriir::rpg::common_events::CommonEvents;

    let legacy_map = Map {
        is_utf8: false,
        legacy: true,
        version: 0x64,
        unknown2: 0,
        unknown3: Bytes::default(),
        tileset_id: 0,
        width: 1,
        height: 1,
        unknown4: None,
        layers: 3,
        tiles: Bytes::from(vec![0u8; 12]),
        events: Vec::new(),
    };
    let dumped_map = legacy_map.dump();
    assert!(Map::parse(&mut Cursor::new(&dumped_map, true)).is_err());

    let legacy_ce = CommonEvents {
        is_utf8: false,
        legacy: true,
        version: 0x8F,
        events: Vec::new(),
        terminator: 0x8F,
    };
    let dumped_ce = legacy_ce.dump();
    assert!(CommonEvents::parse(&mut Cursor::new(&dumped_ce, true)).is_err());
}

#[test]
fn parse_rejects_legacy_common_event_oversized_modern_tail() {
    use fenriir::rpg::common_events::CommonEvents;

    let mut raw = Vec::new();
    raw.push(0x8F); // version (no magic => legacy)
    raw.extend_from_slice(&1u32.to_le_bytes()); // 1 event
    raw.push(0x8E); // HEADER_INDICATOR
    raw.extend_from_slice(&0u32.to_le_bytes()); // id
    raw.extend_from_slice(&0u32.to_le_bytes()); // unknown1
    raw.extend_from_slice(&[0u8; 7]); // unknown2
    raw.extend_from_slice(&[1, 0, 0, 0, 0]); // name ""
    raw.extend_from_slice(&0u32.to_le_bytes()); // 0 commands
    raw.extend_from_slice(&[1, 0, 0, 0, 0]); // unknown11 ""
    raw.extend_from_slice(&[1, 0, 0, 0, 0]); // description ""
    raw.push(0x8F); // DATA_INDICATOR
    raw.extend_from_slice(&0u32.to_le_bytes()); // unknown3
    raw.extend_from_slice(&0u32.to_le_bytes()); // unknown4
    raw.extend_from_slice(&0u32.to_le_bytes()); // unknown5
    raw.extend_from_slice(&0u32.to_le_bytes()); // unknown6
    // unknown7 with count=8 (36 bytes), followed by 0x90 (MODERN_BLOCK_INDICATOR) inside unknown8[0]
    raw.extend_from_slice(&8u32.to_le_bytes());
    raw.extend_from_slice(&[0u8; 25]);
    raw.extend_from_slice(&4u32.to_le_bytes()); // unknown8[0] length = 4 (spans bytes 33..37)
    raw.extend_from_slice(&[0u8; 3]);
    raw.push(0x90);
    for _ in 0..99 {
        raw.extend_from_slice(&[1, 0, 0, 0, 0]);
    }
    raw.push(0x91); // TAIL_INDICATOR
    raw.extend_from_slice(&[1, 0, 0, 0, 0]); // unknown9
    raw.push(0x91); // TAIL_INDICATOR (no extra)
    raw.push(0x8F); // file terminator

    assert!(CommonEvents::parse(&mut Cursor::new(&raw, false)).is_err());
}

#[test]
#[cfg_attr(miri, ignore = "builds megabytes of paths")]
fn many_records_cannot_share_one_long_name() {
    use fenriir::dxa::{
        header::{ATTRIBUTE_DIRECTORY, Directory, FLAG_NO_KEY, FileHead, Head, write_name},
        huffman, lzss,
    };

    const RECORDS: u64 = 17_000;
    let generation = Generation::V8;
    let mut names = Vec::new();
    write_name(&mut names, &[], &[]);
    let long_at = names.len() as u64;
    write_name(&mut names, &[b'a'; 4092], &[b'A'; 4092]);
    let record = |name_address, attributes| {
        FileHead {
            name_address,
            attributes,
            data_address: 0,
            data_size: 0,
            time: [0; 3],
            press_data_size: None,
            huff_press_data_size: None,
        }
        .write(generation, 8)
    };
    let mut files = record(0, ATTRIBUTE_DIRECTORY);
    let first = files.len() as u64;
    for _ in 0..RECORDS {
        files.extend(record(long_at, 0));
    }
    let dirs = Directory::new(generation, 0, u64::MAX, RECORDS, first).write(generation);
    let (name_size, file_size) = (names.len() as u64, files.len() as u64);
    let block = [names, files, dirs].concat();

    let mut bytes = Head {
        version: 8,
        generation,
        head_size: block.len() as u64,
        data_start: 64,
        name_table_start: 64,
        file_table_start: name_size,
        dir_table_start: name_size + file_size,
        char_code_format: 932,
        flags: FLAG_NO_KEY,
        huffman_encode_kb: 0xFF,
        reserve: [0; 15],
    }
    .write();
    bytes.extend(huffman::encode(&lzss::encode(&block, false)));

    assert!(matches!(
        Archive::open(&bytes, b""),
        Err(DxaError::Corrupt {
            what: "paths too long in total"
        })
    ));
}

#[test]
fn no_key_is_ignored_before_v8() {
    for generation in [Generation::V5, Generation::V6] {
        let options = Options {
            no_key: true,
            ..Options::wolf()
        };
        let mut builder = Builder::new(generation).options(options);
        builder.insert(b"a", vec![1, 2, 3]).unwrap();
        let bytes = builder.finish().unwrap();
        let archive = Archive::open(&bytes, b"").unwrap();
        assert_eq!(archive.read(&archive.entries()[0]).unwrap(), [1, 2, 3]);
    }
}

#[test]
fn a_tree_set_by_hand_cannot_make_an_archive_that_does_not_open() {
    use fenriir::dxa::builder::{Builder, Dir, Node};

    for name in [Vec::new(), b"a\0b".to_vec(), vec![b'a'; 4097]] {
        let mut builder = Builder::new(Generation::V8);
        builder.set_root(Dir {
            children: vec![Node::Dir(Dir { name, ..Dir::default() })],
            ..Dir::default()
        });
        assert!(matches!(builder.finish(), Err(DxaError::Invalid { .. })));
    }
}
