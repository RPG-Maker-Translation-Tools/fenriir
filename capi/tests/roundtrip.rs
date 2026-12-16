mod common;

use common::*;
use fenriir::*;
use fenriir_core::{
    dxa::{
        builder::{Builder, Options},
        detect::{self, KNOWN_KEYS},
        header::Generation,
    },
    rpg::{
        coder::FileType,
        common_events::CommonEvents,
        database::Database,
        map::{self, Map},
    },
};
use std::ptr;

const MAP: i32 = FenriirFileType::Map as i32;
const COMMON_EVENT: i32 = FenriirFileType::CommonEvent as i32;
const DATABASE: i32 = FenriirFileType::Database as i32;
const PROJECT: i32 = FenriirFileType::Project as i32;

unsafe fn load(raw: &[u8], file_type: i32, proj_key: i32) -> *mut FenriirDecoded {
    let mut error = slot();
    let decoded = unsafe { fenriir_decoded_load(raw.as_ptr(), raw.len(), file_type, proj_key, &raw mut error) };
    assert_eq!(error, FenriirError::Ok);
    assert!(!decoded.is_null());
    decoded
}

unsafe fn payload(decoded: *const FenriirDecoded) -> Vec<u8> {
    let mut len = 0;
    let ptr = unsafe { fenriir_decoded_payload(decoded, &raw mut len) };
    unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
}



#[test]
fn an_old_encrypted_map_round_trips_through_json_to_its_original_bytes() {
    let decoded_bytes = a_map(true).dump();
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_MAP_HEADER, &decoded_bytes);

    unsafe {
        let decoded = load(&raw, MAP, -1);

        assert_eq!(fenriir_decoded_file_type(decoded), MAP);
        assert!(fenriir_decoded_was_encrypted(decoded));
        assert!(!fenriir_decoded_is_utf8(decoded));
        assert_eq!(fenriir_decoded_proj_key(decoded), -1);
        assert_eq!(fenriir_decoded_step_count(decoded), 1);
        assert_eq!(fenriir_decoded_step_kind(decoded, 0), FenriirStepKind::Wolf2 as i32);
        assert_eq!(fenriir_decoded_step_kind(decoded, 1), -1);
        assert_eq!(payload(decoded), decoded_bytes);

        let mut len = 0;
        fenriir_decoded_prefix(decoded, &raw mut len);
        assert_eq!(len, 0);

        let mut error = slot();
        let json = take(fenriir_decoded_to_json(decoded, &raw mut error));
        assert_eq!(error, FenriirError::Ok);

        let flags = if fenriir_decoded_was_encrypted(decoded) {
            FENRIIR_DUMP_WAS_ENCRYPTED
        } else {
            0
        };
        let written = take(fenriir_from_json(json.as_ptr(), json.len(), MAP, flags, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(written, decoded_bytes, "JSON came back as the decoded bytes");

        // Unchanged, and edited-then-written: both come out in the original wrapper.
        let same = take(fenriir_decoded_encode(decoded, ptr::null(), 0, &raw mut error));
        assert_eq!(same, raw, "an unchanged file re-encodes to the bytes it came from");
        let again = take(fenriir_decoded_encode(
            decoded,
            written.as_ptr(),
            written.len(),
            &raw mut error,
        ));
        assert_eq!(again, raw);

        fenriir_decoded_free(decoded);
    }
}

#[test]
fn an_edit_made_in_json_reaches_the_file() {
    let raw = a_map(false).dump();

    unsafe {
        let decoded = load(&raw, MAP, -1);
        let mut error = slot();
        let json = take(fenriir_decoded_to_json(decoded, &raw mut error));
        let text = String::from_utf8(json).unwrap().replace("\"EV007\"", "\"EDITED\"");

        let written = take(fenriir_from_json(text.as_ptr(), text.len(), MAP, 0, &raw mut error));
        assert_eq!(error, FenriirError::Ok);

        let edited = Map::parse(&mut fenriir_core::rpg::coder::Cursor::new(&written, false)).unwrap();
        assert_eq!(edited.events[0].name.as_slice(), b"EDITED");

        fenriir_decoded_free(decoded);
    }
}

#[test]
fn pre_magic_common_events_round_trip_with_both_tail_shapes() {
    let payload_bytes = some_common_events().dump();
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &payload_bytes);

    unsafe {
        let decoded = load(&raw, COMMON_EVENT, -1);
        assert!(fenriir_decoded_was_encrypted(decoded));
        assert_eq!(payload(decoded), payload_bytes);

        let mut error = slot();
        let json = take(fenriir_decoded_to_json(decoded, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        let written = take(fenriir_from_json(
            json.as_ptr(),
            json.len(),
            COMMON_EVENT,
            FENRIIR_DUMP_WAS_ENCRYPTED,
            &raw mut error,
        ));
        assert_eq!(written, payload_bytes);
        assert_eq!(
            take(fenriir_decoded_encode(decoded, ptr::null(), 0, &raw mut error)),
            raw
        );

        // The stateless entry point agrees with the handle.
        let direct = take(fenriir_to_json(raw.as_ptr(), raw.len(), COMMON_EVENT, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&direct).unwrap(),
            serde_json::from_slice::<serde_json::Value>(&take(fenriir_decoded_to_json(decoded, &raw mut error)))
                .unwrap()
        );

        fenriir_decoded_free(decoded);
    }
}

#[test]
fn a_database_round_trips_both_halves_and_keeps_its_surplus_row_names() {
    let database = a_database();
    let dat = database.dump_dat(false);
    let project = database.dump_project();

    unsafe {
        let dat_decoded = load(&dat, DATABASE, -1);
        let project_decoded = load(&project, PROJECT, fenriir_decoded_proj_key(dat_decoded));
        assert!(!fenriir_decoded_was_encrypted(dat_decoded));

        let mut error = slot();
        let json = take(fenriir_database_decoded_to_json(
            dat_decoded,
            project_decoded,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert!(
            String::from_utf8_lossy(&json).contains("stale2"),
            "the surplus names are in the JSON"
        );

        let back_dat = take(fenriir_database_from_json(
            json.as_ptr(),
            json.len(),
            false,
            0,
            &raw mut error,
        ));
        let back_project = take(fenriir_database_from_json(
            json.as_ptr(),
            json.len(),
            true,
            0,
            &raw mut error,
        ));
        assert_eq!(back_dat, dat);
        assert_eq!(back_project, project);

        // The stateless entry point, and the single-file one refusing a database.
        let direct = take(fenriir_database_to_json(
            dat.as_ptr(),
            dat.len(),
            project.as_ptr(),
            project.len(),
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(direct, json);

        let refused = take(fenriir_decoded_to_json(dat_decoded, &raw mut error));
        assert!(refused.is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        let parsed = Database::parse(
            &mut fenriir_core::rpg::coder::Cursor::new(&back_dat, false),
            &mut fenriir_core::rpg::coder::Cursor::new(&back_project, false),
            false,
        )
        .unwrap();
        assert_eq!(parsed, database);

        fenriir_decoded_free(dat_decoded);
        fenriir_decoded_free(project_decoded);
    }
}

#[test]
fn every_file_type_and_flag_argument_is_validated() {
    unsafe {
        let mut error = slot();
        let raw = a_map(false).dump();

        assert!(fenriir_decoded_load(raw.as_ptr(), raw.len(), 99, -1, &raw mut error).is_null());
        assert_eq!(error, FenriirError::InvalidArgument);
        assert!(take(fenriir_to_json(raw.as_ptr(), raw.len(), -1, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::InvalidArgument);
        assert!(take(fenriir_from_json(raw.as_ptr(), raw.len(), 6, 0, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::InvalidArgument);
        assert!(take(fenriir_magic(42, false, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::InvalidArgument);
        assert!(fenriir_builder_new(7, &raw mut error).is_null());
        assert_eq!(error, FenriirError::InvalidArgument);
    }
}

#[test]
fn magics_match_the_library_in_both_encodings() {
    unsafe {
        let mut error = slot();
        for (file_type, magic) in [
            (MAP, map::MAGIC),
            (COMMON_EVENT, fenriir_core::rpg::common_events::MAGIC),
            (DATABASE, fenriir_core::rpg::database::MAGIC),
            (FenriirFileType::GameDat as i32, fenriir_core::rpg::game_dat::MAGIC),
        ] {
            let sjis = take(fenriir_magic(file_type, false, &raw mut error));
            assert_eq!(sjis, magic.bytes);

            let mut utf8 = magic.bytes.to_vec();
            utf8[magic.utf8_index] = 0x55;
            assert_eq!(take(fenriir_magic(file_type, true, &raw mut error)), utf8);
        }

        assert!(take(fenriir_magic(PROJECT, false, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);
    }
}

#[test]
fn the_stateless_decode_and_project_key_match_the_handle() {
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_MAP_HEADER, &a_map(true).dump());

    unsafe {
        let mut error = slot();
        let direct = take(fenriir_decode(raw.as_ptr(), raw.len(), MAP, -1, &raw mut error));
        assert_eq!(error, FenriirError::Ok);

        let decoded = load(&raw, MAP, -1);
        assert_eq!(direct, payload(decoded));
        fenriir_decoded_free(decoded);

        let dat = a_database().dump_dat(false);
        assert_eq!(fenriir_project_key(dat.as_ptr(), dat.len(), &raw mut error), -1);
        assert_eq!(error, FenriirError::Ok);
    }
}



#[test]
fn commands_are_described_with_their_text_and_location() {
    let raw = a_map_with(
        false,
        vec![a_message("こんにちは".as_bytes()), a_message(&[0x82, 0xA0])],
    )
    .dump();

    unsafe {
        let decoded = load(&raw, MAP, -1);
        let mut error = slot();
        let json = take(fenriir_commands_json(decoded, &raw mut error));
        assert_eq!(error, FenriirError::Ok);

        let commands: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let commands = commands.as_array().unwrap();
        assert_eq!(commands.len(), 2);

        assert_eq!(commands[0]["event"], 7);
        assert_eq!(commands[0]["page"], 0);
        assert_eq!(commands[0]["command"], 0);
        assert_eq!(
            commands[0]["kind"],
            fenriir_core::rpg::command::CommandKind::Message.name()
        );
        assert_eq!(commands[0]["code"], 101);
        assert_eq!(commands[0]["displayed_text"][0], "こんにちは", "UTF-8 text is a string");
        assert_eq!(
            commands[1]["displayed_text"][0],
            serde_json::json!([0x82, 0xA0]),
            "Shift-JIS text keeps its bytes"
        );

        // A database, and anything that has no commands, is refused.
        let dat = load(&a_database().dump_dat(false), DATABASE, -1);
        assert!(take(fenriir_commands_json(dat, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        fenriir_decoded_free(dat);
        fenriir_decoded_free(decoded);
    }
}

#[test]
fn command_kinds_have_names() {
    unsafe {
        for code in [101, 102, 121, 122, 150, 201, 1000, 99_999] {
            let mut len = 0;
            let name = std::slice::from_raw_parts(fenriir_command_kind_name(code, &raw mut len), len);
            assert_eq!(
                name,
                fenriir_core::rpg::command::CommandKind::from_code(code)
                    .name()
                    .as_bytes(),
                "code {code}"
            );
        }
    }
}



#[test]
fn an_archive_repacks_to_itself_through_the_c_api_at_every_crypt_version() {
    for crypt_version in [0x12C, 0x14B, 0x15E] {
        let bytes = wolf_archive(crypt_version);

        unsafe {
            let mut error = slot();
            let archive =
                fenriir_archive_open(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error);
            assert!(!archive.is_null(), "{crypt_version:#x}");

            let mut info = std::mem::zeroed::<FenriirArchiveInfo>();
            assert!(fenriir_archive_info(archive, &raw mut info));
            assert_eq!(info.generation, FenriirGeneration::V8);
            assert_eq!(info.crypt_version, crypt_version);
            assert_eq!(info.entry_count, archive_files().len());
            assert_eq!(fenriir_archive_entry_count(archive), info.entry_count);

            let builder = fenriir_archive_rebuild(archive, &raw mut error);
            assert_eq!(error, FenriirError::Ok);
            let again = take(fenriir_builder_finish(builder, &raw mut error));
            assert_eq!(error, FenriirError::Ok);
            assert_eq!(again, bytes, "{crypt_version:#x}: the archive did not repack to itself");

            fenriir_archive_free(archive);
        }
    }
}

#[test]
fn entry_metadata_and_raw_reads_match_the_rust_archive() {
    let bytes = wolf_archive(0x14B);
    let (reference, _) = detect::open(&bytes, &[]).unwrap();

    unsafe {
        let mut error = slot();
        let archive = fenriir_archive_open(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error);

        for (index, entry) in reference.entries().iter().enumerate() {
            let mut info = std::mem::zeroed::<FenriirEntryInfo>();
            assert!(fenriir_archive_entry_info(archive, index, &raw mut info));

            assert_eq!(
                std::slice::from_raw_parts(info.path, info.path_len),
                entry.path.as_slice()
            );
            assert_eq!(info.size, entry.size);
            assert_eq!(info.attributes, entry.head().attributes);
            assert_eq!(info.time, entry.head().time);
            assert_eq!(info.data_address, entry.head().data_address);
            let (press, huff) = entry.compressed_sizes();
            assert_eq!(
                (info.has_press_size, info.press_size),
                (press.is_some(), press.unwrap_or(0))
            );
            assert_eq!(
                (info.has_huff_size, info.huff_size),
                (huff.is_some(), huff.unwrap_or(0))
            );

            assert_eq!(
                take(fenriir_archive_read(archive, index, &raw mut error)),
                reference.read(entry).unwrap()
            );
            assert_eq!(
                take(fenriir_archive_read_raw(archive, index, &raw mut error)),
                reference.read_raw(entry).unwrap()
            );
        }

        let mut info = std::mem::zeroed::<FenriirEntryInfo>();
        assert!(!fenriir_archive_entry_info(
            archive,
            reference.entries().len(),
            &raw mut info
        ));
        assert!(take(fenriir_archive_read_raw(archive, 9999, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        fenriir_archive_free(archive);
    }
}

#[test]
fn an_archive_opens_with_an_explicit_key_and_refuses_the_wrong_one() {
    let bytes = wolf_archive(0x14B);
    let key = detect::key_for(0x14B).unwrap().key;

    unsafe {
        let mut error = slot();
        let archive =
            fenriir_archive_open_with_key(bytes.as_ptr(), bytes.len(), key.as_ptr(), key.len(), &raw mut error);
        assert!(!archive.is_null());
        assert_eq!(error, FenriirError::Ok);

        let mut len = 0;
        let used = fenriir_archive_key(archive, &raw mut len);
        assert_eq!(std::slice::from_raw_parts(used, len), key);
        fenriir_archive_free(archive);

        let wrong = b"not the key";
        let archive =
            fenriir_archive_open_with_key(bytes.as_ptr(), bytes.len(), wrong.as_ptr(), wrong.len(), &raw mut error);
        assert!(archive.is_null());
        assert_ne!(error, FenriirError::Ok);
    }
}

#[test]
fn a_builder_made_from_scratch_matches_the_rust_builder_and_reopens() {
    let files = archive_files();

    let mut reference = Builder::new(Generation::V6).key(b"c-api-test-key").options(Options {
        max_press: true,
        ..Options::wolf()
    });
    for (path, data) in &files {
        reference.insert(path.as_bytes(), data.clone()).expect("inserting");
    }
    let want = reference.finish().unwrap();

    unsafe {
        let mut error = slot();
        let builder = fenriir_builder_new(FenriirGeneration::V6 as i32, &raw mut error);
        assert_eq!(error, FenriirError::Ok);

        let key = b"c-api-test-key";
        assert!(fenriir_builder_set_key(
            builder,
            key.as_ptr(),
            key.len(),
            &raw mut error
        ));

        let mut options = std::mem::zeroed::<FenriirEncodeOptions>();
        fenriir_builder_options_wolf(&raw mut options);
        assert_eq!(options, Options::wolf().into());
        options.max_press = true;
        assert!(fenriir_builder_set_options(builder, &raw const options));

        let mut current = std::mem::zeroed::<FenriirEncodeOptions>();
        assert!(fenriir_builder_get_options(builder, &raw mut current));
        assert_eq!(current, options);

        for (path, data) in &files {
            assert!(fenriir_builder_insert(
                builder,
                path.as_ptr(),
                path.len(),
                data.as_ptr(),
                data.len(),
                &raw mut error
            ));
        }
        // An empty file may be given as NULL with a zero length.
        let empty = "empty.bin";
        assert!(fenriir_builder_insert(
            builder,
            empty.as_ptr(),
            empty.len(),
            ptr::null(),
            0,
            &raw mut error
        ));

        let got = take(fenriir_builder_finish(builder, &raw mut error));
        assert_eq!(error, FenriirError::Ok);

        // The extra empty file is the only difference from the Rust build.
        let mut with_empty = Builder::new(Generation::V6).key(b"c-api-test-key").options(Options {
            max_press: true,
            ..Options::wolf()
        });
        for (path, data) in &files {
            with_empty.insert(path.as_bytes(), data.clone()).expect("inserting");
        }
        with_empty.insert(empty.as_bytes(), Vec::new()).expect("inserting");
        assert_eq!(got, with_empty.finish().unwrap());
        assert_ne!(got, want);

        let archive = fenriir_archive_open_with_key(got.as_ptr(), got.len(), key.as_ptr(), key.len(), &raw mut error);
        assert!(!archive.is_null());
        let mut info = std::mem::zeroed::<FenriirArchiveInfo>();
        fenriir_archive_info(archive, &raw mut info);
        assert_eq!(info.generation, FenriirGeneration::V6);
        assert_eq!(info.entry_count, files.len() + 1);
        fenriir_archive_free(archive);
    }
}

#[test]
fn replace_and_entry_metadata_are_applied_when_the_archive_is_finished() {
    let bytes = wolf_archive(0x14B);

    unsafe {
        let mut error = slot();
        let archive = fenriir_archive_open(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error);
        let builder = fenriir_archive_rebuild(archive, &raw mut error);

        let path = "noise/64.bin";
        let new = b"replaced contents".to_vec();
        assert!(fenriir_builder_replace(
            builder,
            path.as_ptr(),
            path.len(),
            new.as_ptr(),
            new.len(),
            &raw mut error
        ));
        assert!(!fenriir_builder_replace(
            builder,
            b"missing".as_ptr(),
            7,
            new.as_ptr(),
            new.len(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::OutOfRange);

        let times = [11u64, 22, 33];
        assert!(fenriir_builder_set_entry_meta(
            builder,
            path.as_ptr(),
            path.len(),
            0x20,
            times.as_ptr(),
            &raw mut error
        ));
        assert!(!fenriir_builder_set_entry_meta(
            builder,
            b"missing".as_ptr(),
            7,
            0,
            times.as_ptr(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::OutOfRange);
        assert!(fenriir_builder_set_crypt_version(builder, 0x14B));

        let edited = take(fenriir_builder_finish(builder, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        fenriir_archive_free(archive);

        let archive = fenriir_archive_open(
            edited.as_ptr(),
            edited.len(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut error,
        );
        let index = (0..fenriir_archive_entry_count(archive))
            .find(|index| {
                let mut info = std::mem::zeroed::<FenriirEntryInfo>();
                fenriir_archive_entry_info(archive, *index, &raw mut info);
                std::slice::from_raw_parts(info.path, info.path_len) == path.as_bytes()
            })
            .unwrap();

        assert_eq!(take(fenriir_archive_read(archive, index, &raw mut error)), new);
        let mut info = std::mem::zeroed::<FenriirEntryInfo>();
        fenriir_archive_entry_info(archive, index, &raw mut info);
        assert_eq!((info.attributes, info.time), (0x20, times));
        fenriir_archive_free(archive);
    }
}

#[test]
fn finishing_a_builder_consumes_it() {
    unsafe {
        let mut error = slot();
        assert!(take(fenriir_builder_finish(ptr::null_mut(), &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::NullArgument);

        // Freed by finish: there is nothing for a leak checker to find, and a second finish is the
        // caller's bug, so this only shows the happy path consumes.
        let builder = fenriir_builder_new(FenriirGeneration::V8 as i32, &raw mut error);
        assert!(!take(fenriir_builder_finish(builder, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::Ok);
    }
}



#[test]
fn detection_reports_the_key_and_the_crypt_version() {
    let bytes = wolf_archive(0x15E);
    let known = detect::key_for(0x15E).unwrap();

    unsafe {
        let mut error = slot();
        let mut detected = std::mem::zeroed::<FenriirDetected>();
        assert!(fenriir_detect(
            bytes.as_ptr(),
            bytes.len(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut detected,
            &raw mut error
        ));
        assert_eq!(detected.kind, FenriirDetectedKind::Known);
        assert_eq!(detected.crypt_version, 0x15E);
        assert_eq!(std::slice::from_raw_parts(detected.key, detected.key_len), known.key);

        let mut version = 0u16;
        assert!(fenriir_detect_crypt_version(
            bytes.as_ptr(),
            bytes.len(),
            &raw mut version,
            &raw mut error
        ));
        assert_eq!(version, 0x15E);

        assert!(!fenriir_detect_crypt_version(
            b"nope".as_ptr(),
            4,
            &raw mut version,
            &raw mut error
        ));
        assert_ne!(error, FenriirError::Ok);
    }
}

#[test]
fn the_known_key_table_is_exposed_whole() {
    unsafe {
        assert_eq!(fenriir_known_key_count(), KNOWN_KEYS.len());

        for (index, key) in KNOWN_KEYS.iter().enumerate() {
            let mut out = std::mem::zeroed::<FenriirKnownKey>();
            assert!(fenriir_known_key(index, &raw mut out));
            assert_eq!(out.crypt_version, key.crypt_version);
            assert_eq!(std::slice::from_raw_parts(out.key, out.key_len), key.key);
            assert_eq!(std::slice::from_raw_parts(out.name, out.name_len), key.name.as_bytes());
        }
        let mut out = std::mem::zeroed::<FenriirKnownKey>();
        assert!(!fenriir_known_key(KNOWN_KEYS.len(), &raw mut out));

        assert!(fenriir_key_for(0x14B, &raw mut out));
        assert_eq!(out.crypt_version, 0x14B);
        assert!(!fenriir_key_for(0, &raw mut out));
        assert!(!fenriir_key_for(0xFFFF, &raw mut out));
    }
}

#[test]
fn file_type_enums_agree_with_the_library() {
    for (value, file_type) in [
        (0, FileType::GameDat),
        (1, FileType::CommonEvent),
        (2, FileType::DataBase),
        (3, FileType::Project),
        (4, FileType::Map),
        (5, FileType::TileSetData),
    ] {
        let raw = match file_type {
            FileType::Map => a_map(false).dump(),
            _ => Vec::new(),
        };
        unsafe {
            let name = std::ffi::CStr::from_ptr(fenriir_file_type_name(value));
            assert_ne!(name.to_str().unwrap(), "unknown");
            if !raw.is_empty() {
                let decoded = load(&raw, value, -1);
                assert_eq!(fenriir_decoded_file_type(decoded), value);
                fenriir_decoded_free(decoded);
            }
        }
    }
}

#[test]
fn common_events_parse_through_the_library_too() {
    // A guard that the model used above is the library's own: what the C API calls parseable, the
    // Rust parser reads without complaint.
    let payload_bytes = some_common_events().dump();
    let parsed = CommonEvents::parse(&mut fenriir_core::rpg::coder::Cursor::new(&payload_bytes, false)).unwrap();
    assert_eq!(parsed.events.len(), 2);
}

#[test]
fn the_dump_flags_decide_whether_the_magic_is_written_and_whether_pro_protection_is_stripped() {
    let mut database = a_database();
    // Pro salts descriptions with control characters; those are what FIX_PRO35 takes back out.
    database.types[0].description = bytes(b"th\x01in\x02gs\n");

    unsafe {
        let mut error = slot();
        let json = take(fenriir_database_to_json(
            database.dump_dat(false).as_ptr(),
            database.dump_dat(false).len(),
            database.dump_project().as_ptr(),
            database.dump_project().len(),
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);

        let dat = |flags| {
            let mut error = slot();
            take(fenriir_database_from_json(
                json.as_ptr(),
                json.len(),
                false,
                flags,
                &raw mut error,
            ))
        };

        // Without the flag the magic is written; with it - the file was decrypted - it is not.
        assert_eq!(dat(0), database.dump_dat(false));
        assert_eq!(dat(FENRIIR_DUMP_WAS_ENCRYPTED), database.dump_dat(true));
        assert!(dat(0).len() > dat(FENRIIR_DUMP_WAS_ENCRYPTED).len());

        // The protection layer is kept by default and stripped on request.
        let mut stripped = database.clone();
        stripped.fix_pro35_descriptions();
        assert_ne!(stripped, database);
        assert_eq!(dat(FENRIIR_DUMP_FIX_PRO35), stripped.dump_dat(false));
        assert_eq!(dat(0), database.dump_dat(false));

        let project = |flags| {
            let mut error = slot();
            take(fenriir_database_from_json(
                json.as_ptr(),
                json.len(),
                true,
                flags,
                &raw mut error,
            ))
        };
        assert_eq!(project(FENRIIR_DUMP_FIX_PRO35), stripped.dump_project());
        assert_eq!(project(0), database.dump_project());
    }
}

#[test]
fn the_pro_fix_applies_to_common_events_through_from_json_too() {
    let mut events = some_common_events();
    events.events[0].description = bytes(b"d\x01e\x02sc");
    let payload_bytes = events.dump();
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &payload_bytes);

    unsafe {
        let mut error = slot();
        let decoded = load(&raw, COMMON_EVENT, -1);
        let json = take(fenriir_decoded_to_json(decoded, &raw mut error));

        let flags = FENRIIR_DUMP_WAS_ENCRYPTED;
        assert_eq!(
            take(fenriir_from_json(
                json.as_ptr(),
                json.len(),
                COMMON_EVENT,
                flags,
                &raw mut error
            )),
            payload_bytes
        );

        let mut stripped = events.clone();
        stripped.fix_pro35_descriptions();
        assert_eq!(
            take(fenriir_from_json(
                json.as_ptr(),
                json.len(),
                COMMON_EVENT,
                flags | FENRIIR_DUMP_FIX_PRO35,
                &raw mut error
            )),
            stripped.dump()
        );

        fenriir_decoded_free(decoded);
    }
}

#[test]
fn a_payload_with_the_magic_decryption_consumed_is_refused() {
    let raw = wolf2_encrypt(&PRO_LOOKALIKE_MAP_HEADER, &a_map(true).dump());
    // The same map written as a plain file, which opens with the magic an encrypted one has lost.
    let with_magic = a_map(false).dump();

    unsafe {
        let decoded = load(&raw, MAP, -1);
        let mut error = slot();

        let out = take(fenriir_decoded_encode(
            decoded,
            with_magic.as_ptr(),
            with_magic.len(),
            &raw mut error,
        ));
        assert!(out.is_empty());
        assert_eq!(error, FenriirError::InvalidArgument);

        fenriir_decoded_free(decoded);
    }
}

#[test]
fn a_project_key_that_does_not_fit_sixteen_bits_is_refused() {
    let raw = a_map(false).dump();

    unsafe {
        for key in [-2, 65_536, i32::MAX] {
            let mut error = slot();
            assert!(fenriir_decoded_load(raw.as_ptr(), raw.len(), MAP, key, &raw mut error).is_null());
            assert_eq!(error, FenriirError::InvalidArgument, "{key}");

            let out = take(fenriir_decode(raw.as_ptr(), raw.len(), MAP, key, &raw mut error));
            assert!(out.is_empty());
            assert_eq!(error, FenriirError::InvalidArgument, "{key}");
        }

        for key in [-1, 0, 65_535] {
            fenriir_decoded_free(load(&raw, MAP, key));
        }
    }
}

#[test]
fn detect_handles_extra_keys_custom_needs_pro_key_and_null_arrays() {
    let custom_key = b"my-custom-archive-key";
    let mut builder = Builder::new(Generation::V8).key(custom_key).crypt_version(0);
    builder.insert(b"hello.txt", b"world".to_vec()).unwrap();
    let custom_archive = builder.finish().unwrap();

    // Unknown key with Wolf Pro crypt_version 1000 -> NeedsProKey.
    let mut pro_builder = Builder::new(Generation::V8).key(b"secret-pro-key").crypt_version(1000);
    pro_builder.insert(b"a.bin", b"1234".to_vec()).unwrap();
    let pro_archive = pro_builder.finish().unwrap();

    unsafe {
        let mut error = slot();
        let mut detected = std::mem::zeroed::<FenriirDetected>();

        let key_ptrs = [custom_key.as_ptr()];
        let key_lens = [custom_key.len()];
        assert!(fenriir_detect(
            custom_archive.as_ptr(),
            custom_archive.len(),
            key_ptrs.as_ptr(),
            key_lens.as_ptr(),
            1,
            &raw mut detected,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(detected.kind, FenriirDetectedKind::Custom);
        assert_eq!(std::slice::from_raw_parts(detected.key, detected.key_len), custom_key);

        // Null keys or lens with count > 0 -> NullArgument.
        assert!(!fenriir_detect(
            custom_archive.as_ptr(),
            custom_archive.len(),
            ptr::null(),
            key_lens.as_ptr(),
            1,
            &raw mut detected,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);

        // Null element inside keys -> NullArgument.
        let null_elem = [ptr::null::<u8>()];
        assert!(!fenriir_detect(
            custom_archive.as_ptr(),
            custom_archive.len(),
            null_elem.as_ptr(),
            key_lens.as_ptr(),
            1,
            &raw mut detected,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);

        // NeedsProKey when no key matches a Pro archive.
        assert!(fenriir_detect(
            pro_archive.as_ptr(),
            pro_archive.len(),
            ptr::null(),
            ptr::null(),
            0,
            &raw mut detected,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(detected.kind, FenriirDetectedKind::NeedsProKey);
        assert_eq!(detected.crypt_version, 1000);
        assert!(detected.key.is_null());
        assert_eq!(detected.key_len, 0);
    }
}

#[test]
fn game_dat_round_trips_through_json() {
    use fenriir_core::rpg::{bytes::Bytes, game_dat::GameDat};

    let mut gd = GameDat {
        is_utf8: false,
        unknown1: Bytes::from(vec![0u8; 4]),
        string_count: 8,
        title: bytes(b"Title"),
        magic_string: bytes(b"0000-0000"),
        decrypt_key: bytes(b"k"),
        font: bytes(b"Arial"),
        sub_fonts: [bytes(b"a"), bytes(b"b"), bytes(b"c")],
        default_pc_graphic: bytes(b"pc.png"),
        title_plus: None,
        road_img: None,
        gauge_img: None,
        start_up_msg: None,
        title_msg: None,
        unknown_string14: None,
        file_size: 0,
        unknown_size: 0,
        unknown_word_data: Bytes::from(vec![0u8; 4]),
        int_offset1: 10,
        int_offset2: 20,
        unknown2: Bytes::from(vec![1u8; 8]),
        parsed_len: 0,
    };
    let gd_bytes = gd.dump(false);
    gd.parsed_len = gd_bytes.len() as u32;
    let gd_bytes = gd.dump(false);

    let mut gd_disk = vec![0x00u8];
    gd_disk.extend_from_slice(&gd_bytes);

    unsafe {
        let mut error = slot();
        let decoded_gd = load(&gd_disk, FenriirFileType::GameDat as i32, -1);
        let gd_json = take(fenriir_decoded_to_json(decoded_gd, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        assert!(!gd_json.is_empty());

        let rebuilt_gd = take(fenriir_from_json(
            gd_json.as_ptr(),
            gd_json.len(),
            FenriirFileType::GameDat as i32,
            0,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(rebuilt_gd, gd_bytes);
        fenriir_decoded_free(decoded_gd);
    }
}

#[test]
fn common_event_commands_export_as_json() {
    let mut events = some_common_events();
    events.events[0].commands.push(a_message(b"hi from common event"));
    let ce_bytes = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &events.dump());

    unsafe {
        let mut error = slot();
        let decoded_ce = load(&ce_bytes, COMMON_EVENT, -1);
        let cmds_json = take(fenriir_commands_json(decoded_ce, &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        assert!(
            std::str::from_utf8(&cmds_json)
                .unwrap()
                .contains("hi from common event")
        );
        fenriir_decoded_free(decoded_ce);
    }
}

#[test]
fn from_json_rejects_unsupported_file_types() {
    unsafe {
        let mut error = slot();
        for rejected in [DATABASE, PROJECT, FenriirFileType::TilesetData as i32] {
            let out = take(fenriir_from_json(b"{}".as_ptr(), 2, rejected, 0, &raw mut error));
            assert!(out.is_empty());
            assert_eq!(error, FenriirError::OutOfRange, "type {rejected}");
        }
    }
}

#[test]
fn builder_free_and_null_error_paths() {
    unsafe {
        let mut error = slot();
        let builder = fenriir_builder_new(FenriirGeneration::V8 as i32, &raw mut error);
        assert!(!builder.is_null());

        let opts = FenriirEncodeOptions {
            press: true,
            max_press: false,
            always_huffman: false,
            huffman_encode_kb: 0xFF,
            no_key: false,
        };
        assert!(fenriir_builder_set_options(builder, &raw const opts));
        let mut got_opts = std::mem::zeroed::<FenriirEncodeOptions>();
        assert!(fenriir_builder_get_options(builder, &raw mut got_opts));
        assert_eq!(got_opts.press, opts.press);

        // Null / invalid paths on live builder
        assert!(!fenriir_builder_set_key(builder, ptr::null(), 0, &raw mut error));
        assert_eq!(error, FenriirError::NullArgument);
        assert!(!fenriir_builder_set_options(builder, ptr::null()));
        assert!(!fenriir_builder_get_options(builder, ptr::null_mut()));
        assert!(!fenriir_builder_insert(
            builder,
            b"".as_ptr(),
            0,
            ptr::null(),
            0,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::InvalidArgument);
        assert!(!fenriir_builder_set_entry_meta(
            builder,
            b"a".as_ptr(),
            1,
            0,
            ptr::null(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);

        // Free without finishing, and null free.
        fenriir_builder_free(builder);
        fenriir_builder_free(ptr::null_mut());

        // Null builder checks
        assert!(!fenriir_builder_set_key(
            ptr::null_mut(),
            b"k".as_ptr(),
            1,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
        assert!(!fenriir_builder_set_crypt_version(ptr::null_mut(), 0));
        assert!(!fenriir_builder_set_options(ptr::null_mut(), &raw const opts));
        assert!(!fenriir_builder_get_options(ptr::null(), &raw mut got_opts));
        assert!(!fenriir_builder_insert(
            ptr::null_mut(),
            b"a".as_ptr(),
            1,
            ptr::null(),
            0,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
        assert!(!fenriir_builder_replace(
            ptr::null_mut(),
            b"a".as_ptr(),
            1,
            ptr::null(),
            0,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
        assert!(!fenriir_builder_set_entry_meta(
            ptr::null_mut(),
            b"a".as_ptr(),
            1,
            0,
            [0u64; 3].as_ptr(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
    }
}

#[test]
fn decoded_step_kind_covers_all_variants() {
    use fenriir_core::crypt::{customrng::RngData, datadecrypt};

    unsafe {
        // 1. ProjectXor
        let proj = a_database().dump_project();
        let dec_proj = load(&proj, PROJECT, 123);
        assert_eq!(
            fenriir_decoded_step_kind(dec_proj, 0),
            FenriirStepKind::ProjectXor as i32
        );
        assert_eq!(fenriir_decoded_step_kind(dec_proj, 99), -1);
        assert_eq!(fenriir_decoded_step_kind(ptr::null(), 0), -1);
        fenriir_decoded_free(dec_proj);

        // 2. Wolf35
        let mut v35_buf = fill(256, 0x35);
        v35_buf[1] = 0x50;
        v35_buf[5] = 0x57;
        v35_buf[12] = 0x01;
        assert!(datadecrypt::v3_5::encrypt(&mut v35_buf, datadecrypt::v3_5::FileKind::CommonEvent).is_some());
        let dec_v35 = load(&v35_buf, COMMON_EVENT, -1);
        assert_eq!(fenriir_decoded_step_kind(dec_v35, 0), FenriirStepKind::Wolf35 as i32);
        fenriir_decoded_free(dec_v35);

        // 3. Wolf33
        let mut v33_buf = fill(200, 0x33);
        v33_buf[1] = 0x50;
        v33_buf[5] = 0x56;
        v33_buf[12] = 0x01;
        let mut rd = Box::new(RngData::new());
        assert!(datadecrypt::v3_3::encrypt(&mut v33_buf, &mut rd, FileType::CommonEvent.seed_indices()).is_some());
        let dec_v33 = load(&v33_buf, COMMON_EVENT, -1);
        assert_eq!(fenriir_decoded_step_kind(dec_v33, 0), FenriirStepKind::Wolf33 as i32);
        fenriir_decoded_free(dec_v33);

        // 4. Lz4 (plain 0x00-prefixed DataBase 0xC4 with LZ4-compressed body)
        let db_plain = a_database().dump_dat(false);
        let compressed = fenriir_core::rpg::lz4::compress(&db_plain[10..]);
        let mut lz4_db = vec![0x00u8];
        lz4_db.extend_from_slice(&db_plain[..10]);
        lz4_db.extend_from_slice(&(db_plain[10..].len() as u32).to_le_bytes());
        lz4_db.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        lz4_db.extend_from_slice(&compressed);
        let dec_lz4 = load(&lz4_db, DATABASE, -1);
        assert_eq!(fenriir_decoded_step_kind(dec_lz4, 0), FenriirStepKind::Lz4 as i32);
        fenriir_decoded_free(dec_lz4);
    }
}

#[test]
fn dxa_error_codes_map_unsupported_version_and_corrupt() {
    unsafe {
        let mut error = slot();

        // DxaUnsupportedVersion
        let key = b"unsupported-ver-key";
        let mut ver_builder = Builder::new(Generation::V8).key(key).crypt_version(0);
        ver_builder.insert(b"a.txt", b"x".to_vec()).unwrap();
        let mut bad_ver = ver_builder.finish().unwrap();
        bad_ver[2..4].copy_from_slice(&9u16.to_le_bytes());
        assert!(
            fenriir_archive_open_with_key(bad_ver.as_ptr(), bad_ver.len(), key.as_ptr(), key.len(), &raw mut error)
                .is_null()
        );
        assert_eq!(error, FenriirError::DxaUnsupportedVersion);

        // DxaCorrupt (out-of-bounds file table start in an unencrypted v8 archive)
        let mut corrupt_builder = Builder::new(Generation::V8).options(Options {
            no_key: true,
            ..Options::wolf()
        });
        corrupt_builder.insert(b"a/x", vec![1, 2, 3, 4]).unwrap();
        let mut corrupt_dxa = corrupt_builder.finish().unwrap();
        corrupt_dxa[24..32].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes());
        assert!(
            fenriir_archive_open_with_key(
                corrupt_dxa.as_ptr(),
                corrupt_dxa.len(),
                b"key".as_ptr(),
                3,
                &raw mut error
            )
            .is_null()
        );
        assert_eq!(error, FenriirError::DxaCorrupt);
    }
}

#[test]
fn wolf_error_codes_map_decrypt_bad_magic_truncated_trailing_and_malformed() {
    unsafe {
        let mut error = slot();
        let db_plain = a_database().dump_dat(false);

        // WolfDecrypt (corrupt LZ4 payload in 0xC4 DataBase)
        let mut bad_lz4 = vec![0x00u8];
        bad_lz4.extend_from_slice(&db_plain[..10]);
        bad_lz4.extend_from_slice(&100u32.to_le_bytes());
        bad_lz4.extend_from_slice(&4u32.to_le_bytes());
        bad_lz4.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(fenriir_decoded_load(bad_lz4.as_ptr(), bad_lz4.len(), DATABASE, -1, &raw mut error).is_null());
        assert_eq!(error, FenriirError::WolfDecrypt);

        // WolfBadMagic, WolfTruncated, WolfTrailingBytes, WolfMalformed via fenriir_to_json
        let mut bad_magic = [0x00u8; 32];
        bad_magic[1..5].copy_from_slice(b"NOPE");
        assert!(
            take(fenriir_to_json(
                bad_magic.as_ptr(),
                bad_magic.len(),
                FenriirFileType::GameDat as i32,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::WolfBadMagic);

        let map_bytes = a_map(false).dump();
        assert!(
            take(fenriir_to_json(
                map_bytes.as_ptr(),
                map_bytes.len() - 3,
                MAP,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::WolfTruncated);

        let mut trailing = map_bytes.clone();
        trailing.push(0xAA);
        assert!(take(fenriir_to_json(trailing.as_ptr(), trailing.len(), MAP, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::WolfTrailingBytes);

        // WolfMalformed: Map with invalid terminator byte at the end
        let mut bad_term = map_bytes;
        *bad_term.last_mut().unwrap() = 0x77;
        assert!(take(fenriir_to_json(bad_term.as_ptr(), bad_term.len(), MAP, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::WolfMalformed);
    }
}



#[test]
fn a_save_round_trips_through_json_to_its_original_bytes() {
    let raw = include_bytes!("../../fuzz/seeds/SaveData01.sav");
    let mut error = slot();

    unsafe {
        let json = take(fenriir_save_to_json(raw.as_ptr(), raw.len(), &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        let written = take(fenriir_save_from_json(json.as_ptr(), json.len(), &raw mut error));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(written, raw);
        assert!(!take(fenriir_save_payload(raw.as_ptr(), raw.len(), &raw mut error)).is_empty());

        // Error paths for save helpers.
        assert!(take(fenriir_save_to_json(ptr::null(), 1, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::NullArgument);
        assert!(take(fenriir_save_from_json(ptr::null(), 1, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::NullArgument);
        assert!(take(fenriir_save_payload(ptr::null(), 1, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::NullArgument);

        let bad_json = b"not json";
        assert!(
            take(fenriir_save_from_json(
                bad_json.as_ptr(),
                bad_json.len(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::Json);

        let short_save = [1u8; 4];
        assert!(
            take(fenriir_save_to_json(
                short_save.as_ptr(),
                short_save.len(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::WolfTruncated);
        assert!(
            take(fenriir_save_payload(
                short_save.as_ptr(),
                short_save.len(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::WolfTruncated);
    }
}

#[test]
fn database_decoded_to_json_rejects_mismatched_handle_types() {
    let dat_bytes = include_bytes!("../../fuzz/seeds/database.pair");
    // Use a minimal decoded map and project/dat swap check via decoded handles.
    let mut error = slot();
    unsafe {
        let map_raw = include_bytes!("../../fuzz/seeds/map.mps");
        let map = fenriir_decoded_load(map_raw.as_ptr(), map_raw.len(), MAP, -1, &raw mut error);
        assert_eq!(error, FenriirError::Ok);

        let proj_raw = include_bytes!("../../fuzz/seeds/database.pair");
        let proj = fenriir_decoded_load(proj_raw.as_ptr(), proj_raw.len(), PROJECT, 0, &raw mut error);
        assert_eq!(error, FenriirError::Ok);

        assert!(take(fenriir_database_decoded_to_json(map, proj, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        assert!(take(fenriir_database_decoded_to_json(proj, map, &raw mut error)).is_empty());
        assert_eq!(error, FenriirError::OutOfRange);

        fenriir_decoded_free(proj);
        fenriir_decoded_free(map);
    }
    let _ = dat_bytes;
}
