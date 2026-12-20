#![cfg(feature = "std")]

mod common;

use common::*;
use fenriir::*;
use std::{
    ffi::{CStr, CString},
    ptr,
};

const MAP: i32 = FenriirFileType::Map as i32;
const COMMON_EVENT: i32 = FenriirFileType::CommonEvent as i32;
const DATABASE: i32 = FenriirFileType::Database as i32;
const PROJECT: i32 = FenriirFileType::Project as i32;

unsafe fn text(ptr: *const std::ffi::c_char) -> String {
    assert!(!ptr.is_null());
    unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned()
}

unsafe fn open(dir: &TempDir) -> *mut FenriirGame {
    let path = dir.c_path("");
    let mut error = slot();
    let game = unsafe { fenriir_game_open(path.as_ptr(), &raw mut error) };
    assert_eq!(error, FenriirError::Ok);
    assert!(!game.is_null());
    game
}

unsafe fn load_files(game: *const FenriirGame) -> *mut FenriirDataFiles {
    let mut error = slot();
    let files = unsafe { fenriir_datafiles_load(game, ptr::null(), ptr::null(), 0, &raw mut error) };
    assert_eq!(error, FenriirError::Ok);
    assert!(!files.is_null());
    files
}

/// Find a data file by name.
unsafe fn index_of(files: *const FenriirDataFiles, wanted: &str) -> usize {
    unsafe {
        (0..fenriir_datafiles_count(files))
            .find(|index| {
                let mut len = 0;
                let name = fenriir_datafiles_name(files, *index, &raw mut len);
                std::slice::from_raw_parts(name, len) == wanted.as_bytes()
            })
            .unwrap_or_else(|| panic!("{wanted} is not among the data files"))
    }
}

#[test]
fn a_packed_game_opens_and_lists_what_it_holds() {
    let dir = TempDir::new("packed");
    packed_game(&dir);

    unsafe {
        let game = open(&dir);

        assert_eq!(fenriir_game_archive_count(game), 1);
        assert!(text(fenriir_game_archive_path(game, 0)).ends_with("Data.wolf"));
        assert!(fenriir_game_archive_path(game, 1).is_null());
        assert!(fenriir_game_has_executable(game));
        assert!(!fenriir_game_is_pro(game));
        assert!(fenriir_game_carrier(game).is_null());
        assert!(!text(fenriir_game_root(game)).is_empty());
        // This game keeps its archive in the root rather than in a Data/ directory.
        assert_eq!(text(fenriir_game_data_folder(game)), text(fenriir_game_root(game)));

        let mut error = slot();
        let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
        assert_eq!(
            fenriir_game_pro_archive_key(game, &raw mut key, &raw mut error),
            0,
            "not Wolf Pro is not an error"
        );
        assert_eq!(error, FenriirError::Ok);

        let files = load_files(game);
        assert_eq!(fenriir_datafiles_count(files), game_files().len());
        for (path, data) in game_files() {
            let index = index_of(files, path);
            let mut len = 0;
            let raw = fenriir_datafiles_raw(files, index, &raw mut len);
            assert_eq!(std::slice::from_raw_parts(raw, len), data.as_slice(), "{path}");
        }
        assert_eq!(
            fenriir_datafiles_file_type(files, index_of(files, "MapData/000.mps")),
            MAP
        );
        assert_eq!(
            fenriir_datafiles_file_type(files, index_of(files, "BasicData/DataBase.project")),
            PROJECT
        );
        assert_eq!(fenriir_datafiles_file_type(files, 999), -1);
        assert!(fenriir_datafiles_name(files, 999, ptr::null_mut()).is_null());

        fenriir_datafiles_free(files);
        fenriir_game_free(game);
    }
}

#[test]
fn an_unpacked_game_is_read_straight_off_disk() {
    let dir = TempDir::new("unpacked");
    unpacked_game(&dir);

    unsafe {
        let game = open(&dir);
        assert_eq!(fenriir_game_archive_count(game), 0);
        assert!(text(fenriir_game_data_folder(game)).ends_with("Data"));

        let files = load_files(game);
        assert_eq!(fenriir_datafiles_count(files), game_files().len());
        fenriir_datafiles_free(files);
        fenriir_game_free(game);
    }
}

#[test]
fn data_files_decode_and_parse_like_the_rust_crate_does() {
    let dir = TempDir::new("decode");
    packed_game(&dir);

    unsafe {
        let game = open(&dir);
        let files = load_files(game);
        let mut error = slot();

        // An old encrypted map: decoded, and parsed into JSON.
        let map = index_of(files, "MapData/000.mps");
        let decoded = fenriir_datafiles_decode(files, map, &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        assert!(fenriir_decoded_was_encrypted(decoded));
        assert_eq!(
            take(fenriir_decoded_encode(decoded, ptr::null(), 0, &raw mut error)),
            game_files()[0].1
        );
        fenriir_decoded_free(decoded);

        let json: serde_json::Value =
            serde_json::from_slice(&take(fenriir_datafiles_to_json(files, map, &raw mut error))).unwrap();
        assert_eq!(json["events"][0]["name"], "EV007");

        // The common events too, and a database - whose project is found for us.
        let events = take(fenriir_datafiles_to_json(
            files,
            index_of(files, "BasicData/CommonEvent.dat"),
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert!(!events.is_empty());

        let database = index_of(files, "BasicData/DataBase.dat");
        let json: serde_json::Value =
            serde_json::from_slice(&take(fenriir_datafiles_to_json(files, database, &raw mut error))).unwrap();
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(json["types"][0]["trailing_row_names"].as_array().unwrap().len(), 2);

        // A .project on its own is decoded - with its dat's key - but not parsed alone.
        let project = index_of(files, "BasicData/DataBase.project");
        let decoded = fenriir_datafiles_decode(files, project, &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        fenriir_decoded_free(decoded);
        assert!(take(fenriir_datafiles_to_json(files, project, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        assert!(fenriir_datafiles_decode(files, 999, &raw mut error).is_null());
        assert_eq!(error, FenriirError::OutOfRange);

        let dictionary = fenriir_datafiles_wolfx_dictionary(files, &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        assert!(!dictionary.is_null());
        fenriir_dictionary_free(dictionary);

        fenriir_datafiles_free(files);
        fenriir_game_free(game);
    }
}

#[test]
fn a_game_is_extracted_to_disk() {
    let dir = TempDir::new("extract_src");
    packed_game(&dir);
    let out = TempDir::new("extract_out");

    unsafe {
        let game = open(&dir);
        let mut error = slot();
        let mut count = 0;
        let out_dir = out.c_path("extracted");
        assert!(fenriir_game_extract_all(
            game,
            out_dir.as_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut count,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(count, game_files().len());

        for (path, data) in game_files() {
            let written = std::fs::read(out.path().join("extracted").join(path)).unwrap_or_else(|_| panic!("{path}"));
            assert_eq!(written, data, "{path}");
        }
        fenriir_game_free(game);
    }
}

#[test]
fn an_archive_file_is_read_with_its_key() {
    let dir = TempDir::new("read_archive");
    packed_game(&dir);
    let path = dir.c_path("Data.wolf");

    unsafe {
        let mut error = slot();
        let mut key = FenriirBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
        let bytes = take(fenriir_read_archive(
            path.as_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut key,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert!(!bytes.is_empty());
        assert_eq!(take(key), fenriir_core::dxa::detect::key_for(0x14B).unwrap().key);

        let missing = dir.c_path("missing.wolf");
        assert!(
            take(fenriir_read_archive(
                missing.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null_mut(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::Io);

        // Non-empty `extra_keys` opens a custom-keyed archive.
        let mut builder =
            fenriir_core::dxa::builder::Builder::new(fenriir_core::dxa::header::Generation::V8).key(b"custom-capi-key");
        builder.insert(b"hello.txt", b"world".to_vec()).unwrap();
        let custom_dir = TempDir::new("read_archive_custom");
        std::fs::write(custom_dir.path().join("Data.wolf"), builder.finish().unwrap()).unwrap();
        let custom_path = custom_dir.c_path("Data.wolf");
        let extra = b"custom-capi-key";
        let extra_ptrs = [extra.as_ptr()];
        let extra_lens = [extra.len()];
        let mut custom_key = FenriirBuffer {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        };
        let custom_bytes = take(fenriir_read_archive(
            custom_path.as_ptr(),
            extra_ptrs.as_ptr(),
            extra_lens.as_ptr(),
            1,
            &raw mut custom_key,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert!(!custom_bytes.is_empty());
        assert_eq!(take(custom_key), extra);
    }
}

#[test]
fn extracting_two_entries_with_colliding_names_returns_collision() {
    use fenriir_core::dxa::builder::{Builder, File, Node};
    use fenriir_core::dxa::header::Generation;

    let mut builder = Builder::new(Generation::V8).key(b"collision-key");
    builder.root.children.push(Node::File(File {
        name: b"dup.txt".to_vec(),
        attributes: 0,
        time: [0; 3],
        data: b"one".to_vec(),
    }));
    builder.root.children.push(Node::File(File {
        name: b"DUP.txt".to_vec(),
        attributes: 0,
        time: [0; 3],
        data: b"two".to_vec(),
    }));

    let dir = TempDir::new("extract_collision");
    std::fs::write(dir.path().join("Data.wolf"), builder.finish().unwrap()).unwrap();
    let out = TempDir::new("extract_collision_out");

    unsafe {
        let game = open(&dir);
        let mut error = slot();
        let mut count = 0;
        let out_dir = out.c_path("extracted");
        let extra = b"collision-key";
        let extra_ptrs = [extra.as_ptr()];
        let extra_lens = [extra.len()];
        assert!(!fenriir_game_extract_all(
            game,
            out_dir.as_ptr(),
            extra_ptrs.as_ptr(),
            extra_lens.as_ptr(),
            1,
            &raw mut count,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Collision);
        fenriir_game_free(game);
    }
}

#[test]
fn a_directory_that_is_not_a_game_is_refused_with_a_message() {
    let dir = TempDir::new("not_a_game");
    let path = dir.c_path("");

    unsafe {
        let mut error = slot();
        assert!(fenriir_game_open(path.as_ptr(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::NotAGame);

        let mut len = 0;
        let message = std::slice::from_raw_parts(fenriir_last_error_message(&raw mut len), len);
        let message = std::str::from_utf8(message).unwrap();
        assert!(message.contains("no Wolf game"), "{message:?}");

        assert!(fenriir_game_open(ptr::null(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::NullArgument);

        let not_utf8 = CString::new(vec![0xFFu8, 0xFE]).unwrap();
        assert!(fenriir_game_open(not_utf8.as_ptr(), &raw mut error).is_null());
        // Unix paths are any bytes, so this is a folder that is not there; elsewhere it is not text.
        assert_eq!(
            error,
            if cfg!(unix) {
                FenriirError::NotAGame
            } else {
                FenriirError::InvalidArgument
            }
        );
    }
}

#[test]
fn wolf_pro_is_detected_from_its_carrier_and_its_key_recovered() {
    let dir = TempDir::new("pro");
    unpacked_game(&dir);

    let mut carrier = fill(0x5CB8 + 64, 1);
    carrier[0] = 0xA0;
    carrier[19] = 17;
    std::fs::write(dir.path().join("Data").join("Data2.wolf"), &carrier).unwrap();

    let mut copy = carrier.clone();
    let want = fenriir_core::pro::dxarc_key(&mut copy).unwrap();

    unsafe {
        let game = open(&dir);
        assert!(fenriir_game_is_pro(game));
        assert!(text(fenriir_game_carrier(game)).ends_with("Data2.wolf"));

        let mut error = slot();
        let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
        assert_eq!(fenriir_game_pro_archive_key(game, &raw mut key, &raw mut error), 1);
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(&key.key[..key.key_len], want.key.as_slice());
        assert_eq!(key.crypt_version, want.crypt_version);

        fenriir_game_free(game);
    }
}

#[test]
fn entry_names_are_classified_and_projects_paired_by_wolfs_own_rules() {
    unsafe {
        let class = |name: &str| fenriir_classify(name.as_ptr(), name.len());

        assert_eq!(class("MapData/001.mps"), MAP);
        assert_eq!(class("BasicData/CommonEvent.dat"), COMMON_EVENT);
        assert_eq!(class("BasicData/DataBase.dat"), DATABASE);
        assert_eq!(class("BasicData/DataBase.project"), PROJECT);
        assert_eq!(class("BasicData/Game.dat"), FenriirFileType::GameDat as i32);
        assert_eq!(class("BasicData/SysDataBaseBasic.dat"), -1);
        assert_eq!(class("BasicData/icon000.png"), -1);
        assert_eq!(fenriir_classify(ptr::null(), 0), -1);
        // Shift-JIS trail byte 0x5C must not act as a separator before `Game.dat`.
        assert_eq!(fenriir_classify(b"\x95\\Game.dat".as_ptr(), 10), -1);
        assert_eq!(
            fenriir_classify(b"\x95\\\\Game.dat".as_ptr(), 11),
            FenriirFileType::GameDat as i32
        );

        let mut error = slot();
        let name = "BasicData/DataBase.dat";
        assert_eq!(
            take(fenriir_project_name(name.as_ptr(), name.len(), &raw mut error)),
            b"BasicData/DataBase.project"
        );
        let sjis = b"\x95\\DataBase.dat";
        assert_eq!(
            take(fenriir_project_name(sjis.as_ptr(), sjis.len(), &raw mut error)),
            b"\x95\\DataBase.project"
        );

        let carrier = |path: &str| fenriir_is_carrier(CString::new(path).unwrap().as_ptr());
        assert!(carrier("Data/Game.wolf"));
        assert!(carrier("Data/DATA2.wolf"));
        assert!(!carrier("Data/BasicData.wolf"));
        assert!(!fenriir_is_carrier(ptr::null()));
    }
}

#[test]
fn the_last_error_message_belongs_to_the_calling_thread() {
    unsafe {
        let mut error = slot();
        assert!(fenriir_archive_open(b"x".as_ptr(), 1, ptr::null(), ptr::null(), 0, &raw mut error).is_null());
        assert_ne!(error, FenriirError::Ok);

        let mut len = 0;
        fenriir_last_error_message(&raw mut len);
        assert!(len > 0, "this thread has a message");

        let other = std::thread::spawn(|| {
            let mut len = usize::MAX;
            fenriir_last_error_message(&raw mut len);
            len
        })
        .join()
        .unwrap();
        assert_eq!(other, 0, "another thread starts with none");
    }
}

#[test]
fn the_version_and_error_names_are_readable() {
    unsafe {
        let mut len = 0;
        let version = std::slice::from_raw_parts(fenriir_version(&raw mut len), len);
        assert_eq!(version, env!("CARGO_PKG_VERSION").as_bytes());

        assert_eq!(text(fenriir_error_name(FenriirError::NotAGame as i32)), "not a game");
        assert_eq!(text(fenriir_file_type_name(MAP)), "map");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn game_error_mappings_and_null_or_out_of_range_checks() {
    use fenriir_core::dxa::{builder::Builder, header::Generation};

    unsafe {
        let mut error = slot();
        let mut pro_key = std::mem::zeroed::<FenriirProArchiveKey>();

        // fenriir_game_pro_archive_key null checks & non-Pro game
        assert_eq!(
            fenriir_game_pro_archive_key(ptr::null(), &raw mut pro_key, &raw mut error),
            -1
        );
        assert_eq!(error, FenriirError::NullArgument);

        let dir = TempDir::new("game_errs");
        packed_game(&dir);
        let game = open(&dir);
        assert_eq!(fenriir_game_pro_archive_key(game, ptr::null_mut(), &raw mut error), -1);
        assert_eq!(error, FenriirError::NullArgument);
        assert_eq!(fenriir_game_pro_archive_key(game, &raw mut pro_key, &raw mut error), 0);
        assert_eq!(error, FenriirError::Ok);

        // fenriir_game_extract_all null checks & invalid extra_keys
        let out_dir = dir.c_path("out");
        assert!(!fenriir_game_extract_all(
            ptr::null(),
            out_dir.as_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            ptr::null_mut(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
        assert!(!fenriir_game_extract_all(
            game,
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
            ptr::null_mut(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
        let bad_lens = [1usize];
        assert!(!fenriir_game_extract_all(
            game,
            out_dir.as_ptr(),
            ptr::null(),
            bad_lens.as_ptr(),
            1,
            ptr::null_mut(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);

        // fenriir_datafiles_to_json & fenriir_datafiles_wolfx_dictionary null/out-of-range
        assert!(take(fenriir_datafiles_to_json(ptr::null(), 0, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::NullArgument);
        assert!(fenriir_datafiles_wolfx_dictionary(ptr::null(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::NullArgument);

        let files = load_files(game);
        let count = fenriir_datafiles_count(files);
        assert!(take(fenriir_datafiles_to_json(files, count + 10, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        // Find the .project file and confirm fenriir_datafiles_to_json refuses it with OutOfRange.
        let proj_idx = index_of(files, "BasicData/DataBase.project");
        assert!(take(fenriir_datafiles_to_json(files, proj_idx, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        fenriir_datafiles_free(files);
        fenriir_game_free(game);

        // Unpacked game with DataBase.dat missing DataBase.project -> OutOfRange,
        // plus corrupt MapData/000.mps -> Data error in wolfx_dictionary.
        let orphan_dir = TempDir::new("game_orphan_db");
        let db_dat = orphan_dir.path().join("Data/BasicData/DataBase.dat");
        std::fs::create_dir_all(db_dat.parent().unwrap()).unwrap();
        std::fs::write(&db_dat, a_database().dump_dat(false)).unwrap();
        let bad_map = orphan_dir.path().join("Data/MapData/000.mps");
        std::fs::create_dir_all(bad_map.parent().unwrap()).unwrap();
        std::fs::write(&bad_map, b"\x00NOT_A_MAP_AT_ALL_0123456789ABCDEF").unwrap();

        let orphan_game = open(&orphan_dir);
        let orphan_files = load_files(orphan_game);
        let db_idx = index_of(orphan_files, "BasicData/DataBase.dat");
        assert!(take(fenriir_datafiles_to_json(orphan_files, db_idx, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        assert!(fenriir_datafiles_wolfx_dictionary(orphan_files, &raw mut error).is_null());
        assert_eq!(error, FenriirError::WolfTruncated);

        fenriir_datafiles_free(orphan_files);
        fenriir_game_free(orphan_game);

        // Packed game with Pro carrier too small -> ProCarrierTooSmall,
        // and archive with unsafe path -> UnsafePath.
        let bad_pro_dir = TempDir::new("game_bad_pro");
        std::fs::write(bad_pro_dir.path().join("Game.wolf"), b"\xA0short_pro_carrier").unwrap();
        std::fs::write(bad_pro_dir.path().join("Game.exe"), b"").unwrap();

        let bad_pro_game = open(&bad_pro_dir);
        assert_eq!(
            fenriir_game_pro_archive_key(bad_pro_game, &raw mut pro_key, &raw mut error),
            -1
        );
        assert_eq!(error, FenriirError::ProCarrierTooSmall);
        fenriir_game_free(bad_pro_game);

        let unsafe_dir = TempDir::new("game_unsafe_path");
        let key = fenriir_core::dxa::detect::key_for(0x14B).unwrap().key;
        let mut unsafe_builder = Builder::new(Generation::V8).key(key).crypt_version(0x14B);
        unsafe_builder.insert(b"../escape.txt", fill(1024, 7)).unwrap();
        std::fs::write(unsafe_dir.path().join("Data.wolf"), unsafe_builder.finish().unwrap()).unwrap();
        std::fs::write(unsafe_dir.path().join("Game.exe"), b"").unwrap();

        let unsafe_game = open(&unsafe_dir);
        let unsafe_out = unsafe_dir.c_path("extracted");
        assert!(!fenriir_game_extract_all(
            unsafe_game,
            unsafe_out.as_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            ptr::null_mut(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::UnsafePath);
        fenriir_game_free(unsafe_game);
    }
}
