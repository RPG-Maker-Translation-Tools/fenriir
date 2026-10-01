//! Archives, through the wasm API: opening, reading, repacking, building, and detecting keys.
#![allow(
    clippy::assert_is_empty,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Fixtures use bounded values, intentional wire bytes and descriptive format names."
)]
#![cfg(target_arch = "wasm32")]

mod common;

use common::*;
use fenriir_wasm::{
    Archive, Builder, Generation, detect_archive, detect_crypt_version, key_for, known_keys, wolf_options,
};
use js_sys::{BigUint64Array, Reflect};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_test::wasm_bindgen_test;

const WOLF_CRYPT_VERSIONS: [u16; 3] = [0x12C, 0x14B, 0x15E];

#[wasm_bindgen_test]
fn every_wolf_crypt_version_opens_reads_and_repacks_to_itself() {
    for crypt_version in WOLF_CRYPT_VERSIONS {
        let bytes = wolf_archive(crypt_version);
        let archive = Archive::new(bytes.clone(), None).unwrap();

        assert_eq!(archive.crypt_version(), crypt_version);
        assert_eq!(archive.generation(), Generation::V8);
        assert!(archive.key_name().is_some(), "{crypt_version:#x} is a built-in key");

        let files = archive_files();
        assert_eq!(archive.entry_count(), files.len());
        for index in 0..archive.entry_count() {
            // The entries are in the order the tree is walked, not the order they went in.
            let stored = uint8(&get(&archive.entry(index).unwrap(), "path"));
            let (_, expected) = files
                .iter()
                .find(|(candidate, _)| candidate.as_bytes() == stored.as_slice())
                .expect("every entry is one of the files");
            assert_eq!(
                archive.read(index).unwrap(),
                *expected,
                "{crypt_version:#x} entry {index}"
            );
        }

        let repacked = archive.rebuild().unwrap().finish().unwrap();
        assert_eq!(repacked, bytes, "{crypt_version:#x} repacks to the very same bytes");
    }
}

#[wasm_bindgen_test]
fn an_entry_says_everything_the_file_table_records() {
    let archive = Archive::new(wolf_archive(0x14B), None).unwrap();
    let files = archive_files();

    let entries = archive.entries();
    assert_eq!(entries.length() as usize, files.len());

    for index in 0..archive.entry_count() {
        let listed = entries.get(index as u32);
        let entry = archive.entry(index).unwrap();

        let path = uint8(&get(&entry, "path"));
        assert_eq!(uint8(&get(&listed, "path")), path);
        assert_eq!(text(&get(&entry, "pathLossy")), String::from_utf8_lossy(&path));

        let (_, data) = files.iter().find(|(name, _)| name.as_bytes() == path).unwrap();
        assert_eq!(number(&get(&entry, "size")) as usize, data.len());

        let times = get(&entry, "times")
            .dyn_into::<BigUint64Array>()
            .expect("a BigUint64Array");
        assert_eq!(times.length(), 3);
        assert!(number(&get(&entry, "dataAddress")) >= 0.0);

        // A file is stored compressed only when that made it smaller; what the table says it takes
        // is what is stored, while `readRaw` hands back the file itself.
        if let Some(press) = get(&entry, "pressSize").as_f64() {
            assert!((press as usize) < data.len());
        }
        assert_eq!(archive.read_raw(index).unwrap(), *data);
    }

    // The repetitive text is the one that compresses.
    let text_index = (0..archive.entry_count())
        .find(|index| text(&get(&archive.entry(*index).unwrap(), "pathLossy")).ends_with("repeat.txt"))
        .unwrap();
    assert!(get(&archive.entry(text_index).unwrap(), "pressSize").as_f64().is_some());

    assert_eq!(code_of(archive.entry(archive.entry_count())), "OutOfRange");
    assert_eq!(code_of(archive.read(usize::MAX)), "OutOfRange");
    assert_eq!(code_of(archive.read_raw(usize::MAX)), "OutOfRange");
}

#[wasm_bindgen_test]
fn detection_tells_known_keys_from_custom_ones_and_refuses_the_rest() {
    let bytes = wolf_archive(0x14B);
    let known = detect_archive(&bytes, None).unwrap();
    assert_eq!(text(&get(&known, "kind")), "known");
    assert_eq!(number(&get(&known, "cryptVersion")) as u16, 0x14B);
    assert_eq!(
        uint8(&get(&known, "key")),
        fenriir::dxa::detect::key_for(0x14B).unwrap().key
    );
    assert!(!text(&get(&known, "name")).is_empty());
    assert_eq!(detect_crypt_version(&bytes).unwrap(), 0x14B);

    // A key nobody has heard of needs to be handed in.
    let mut builder = Builder::new(Generation::V8);
    builder.set_key(b"my own key");
    builder.insert(b"a.txt", b"hello".to_vec()).unwrap();
    let custom = builder.finish().unwrap();

    assert_eq!(code_of(detect_archive(&custom, None)), "DxaUndecryptable");
    assert_eq!(code_of(Archive::new(custom.clone(), None)), "DxaUndecryptable");

    let found = detect_archive(&custom, Some(keys(&[b"nope", b"my own key"]))).unwrap();
    assert_eq!(text(&get(&found, "kind")), "custom");
    assert_eq!(uint8(&get(&found, "key")), b"my own key");
    assert!(get(&found, "name").is_undefined());

    let archive = Archive::new(custom.clone(), Some(keys(&[b"my own key"]))).unwrap();
    assert_eq!(archive.key(), b"my own key");
    assert!(archive.key_name().is_none());
    assert_eq!(archive.read(0).unwrap(), b"hello");

    // Skipping detection altogether.
    assert_eq!(
        Archive::with_key(custom.clone(), b"my own key")
            .unwrap()
            .read(0)
            .unwrap(),
        b"hello"
    );
    assert!(code_of(Archive::with_key(custom, b"wrong")).starts_with("Dxa"));

    // Not an archive at all, and not even keys that are keys.
    assert_eq!(
        code_of(Archive::new(b"definitely not an archive".to_vec(), None)),
        "DxaUndecryptable"
    );
    assert_eq!(
        code_of(Archive::new(
            wolf_archive(0x14B),
            Some(js_sys::Array::of1(&JsValue::from(1)))
        )),
        "InvalidArgument"
    );
}

#[wasm_bindgen_test]
fn the_built_in_key_table_is_exposed() {
    let all = known_keys();
    assert_eq!(all.length() as usize, fenriir::dxa::detect::KNOWN_KEYS.len());
    assert!(all.length() > 0);

    for (index, expected) in fenriir::dxa::detect::KNOWN_KEYS.iter().enumerate() {
        let key = all.get(index as u32);
        assert_eq!(text(&get(&key, "name")), expected.name);
        assert_eq!(number(&get(&key, "cryptVersion")) as u16, expected.crypt_version);
        assert_eq!(uint8(&get(&key, "key")), expected.key);
    }

    let by_version = key_for(0x14B);
    assert_eq!(
        uint8(&get(&by_version, "key")),
        fenriir::dxa::detect::key_for(0x14B).unwrap().key
    );
    assert!(key_for(0).is_undefined());
    assert!(key_for(0xFFFF).is_undefined());
}

#[wasm_bindgen_test]
fn an_archive_is_built_from_scratch_and_reads_back() {
    for (generation, expected) in [(Generation::V5, 5), (Generation::V6, 6), (Generation::V8, 8)] {
        let mut builder = Builder::new(generation);
        builder.set_key(b"scratch");
        builder.insert(b"dir/one.txt", b"first".to_vec()).unwrap();
        builder.insert(b"dir\\two.txt", b"second".to_vec()).unwrap();
        builder.insert(b"three.bin", fill(300, 3)).unwrap();

        // Replacing keeps the file; replacing what is not there says so.
        assert!(builder.replace(b"dir/one.txt", b"FIRST".to_vec()));
        assert!(!builder.replace(b"dir/missing.txt", b"x".to_vec()));

        let archive = Archive::with_key(builder.finish().unwrap(), b"scratch").unwrap();
        assert_eq!(archive.entry_count(), 3, "generation {expected}");
        assert_eq!(archive.generation(), generation);

        let find = |wanted: &[u8]| {
            (0..archive.entry_count())
                .find(|index| uint8(&get(&archive.entry(*index).unwrap(), "path")).ends_with(wanted))
                .unwrap()
        };
        assert_eq!(archive.read(find(b"one.txt")).unwrap(), b"FIRST");
        assert_eq!(archive.read(find(b"two.txt")).unwrap(), b"second");
        assert_eq!(archive.read(find(b"three.bin")).unwrap(), fill(300, 3));
    }
}

#[wasm_bindgen_test]
fn the_crypt_version_and_the_compression_options_are_set_and_read_back() {
    let defaults = wolf_options().unwrap();
    assert_eq!(get(&defaults, "press").as_bool(), Some(true));

    let mut builder = Builder::new(Generation::V8);
    assert_eq!(
        js_sys::JSON::stringify(&builder.get_options().unwrap()).unwrap(),
        js_sys::JSON::stringify(&defaults).unwrap()
    );

    // A partial object changes only what it names, and the rest is Wolf's, not what was set before.
    let wanted = js_sys::Object::new();
    set(&wanted, "press", &JsValue::FALSE);
    set(&wanted, "huffmanEncodeKb", &JsValue::from(7));
    builder.set_options(wanted.into()).unwrap();

    let now = builder.get_options().unwrap();
    assert_eq!(get(&now, "press").as_bool(), Some(false));
    assert_eq!(number(&get(&now, "huffmanEncodeKb")), 7.0);
    assert_eq!(get(&now, "maxPress"), get(&defaults, "maxPress"));

    // A typo is an error, not a setting that quietly does nothing.
    let typo = js_sys::Object::new();
    set(&typo, "presss", &JsValue::TRUE);
    assert_eq!(code_of(builder.set_options(typo.into())), "Model");

    builder.set_key(fenriir::dxa::detect::key_for(0x14B).unwrap().key);
    builder.set_crypt_version(0x14B);
    builder.insert(b"a.bin", fill(2000, 1)).unwrap();
    let archive = Archive::new(builder.finish().unwrap(), None).unwrap();
    assert_eq!(archive.crypt_version(), 0x14B);
}

#[wasm_bindgen_test]
fn entry_attributes_and_times_are_set_for_files_and_directories() {
    let mut builder = Builder::new(Generation::V8);
    builder.set_key(b"meta");
    builder.insert(b"dir/file.txt", b"content".to_vec()).unwrap();

    let times = [0x01D0_0000_0000_0001u64, 0x01D0_0000_0000_0002, 0x01D0_0000_0000_0003];
    builder.set_entry_meta(b"dir/file.txt", 32.0, &times).unwrap();
    builder.set_entry_meta(b"dir", 16.0, &times).unwrap();

    assert_eq!(
        code_of(builder.set_entry_meta(b"dir/nothing", 0.0, &times)),
        "OutOfRange"
    );
    assert_eq!(
        code_of(builder.set_entry_meta(b"dir", 0.0, &times[..2])),
        "InvalidArgument"
    );
    assert_eq!(code_of(builder.set_entry_meta(b"dir", -1.0, &times)), "InvalidArgument");
    assert_eq!(code_of(builder.set_entry_meta(b"dir", 1.5, &times)), "InvalidArgument");
    assert_eq!(
        code_of(builder.set_entry_meta(b"dir", f64::NAN, &times)),
        "InvalidArgument"
    );

    let archive = Archive::with_key(builder.finish().unwrap(), b"meta").unwrap();
    let entry = archive.entry(0).unwrap();
    assert_eq!(number(&get(&entry, "attributes")), 32.0);

    // FILETIMEs are too large for a number, which is why they are 64-bit integers.
    let read = get(&entry, "times").dyn_into::<BigUint64Array>().unwrap().to_vec();
    assert_eq!(read, times);
}

#[wasm_bindgen_test]
fn a_thrown_error_is_a_named_error_with_a_code() {
    let failure = Archive::new(vec![1, 2, 3], None).err().unwrap();
    let thrown: JsValue = failure.into();

    assert!(thrown.is_instance_of::<js_sys::Error>());
    assert_eq!(text(&get(&thrown, "name")), "FenriirError");
    assert_eq!(text(&get(&thrown, "code")), "DxaUndecryptable");
    assert!(!text(&Reflect::get(&thrown, &JsValue::from_str("message")).unwrap()).is_empty());
}

#[wasm_bindgen_test]
fn read_strips_wolfs_anti_extraction_notice_and_read_raw_keeps_it_so_a_repack_is_exact() {
    const NOTICE: &[u8] = b"Extracting data from encrypted files violates the guidelines.\0";
    let mut with_notice = NOTICE.to_vec();
    with_notice.extend_from_slice(b"the real contents");

    let mut builder = Builder::new(Generation::V8);
    builder.set_key(b"notice");
    builder.insert(b"BasicData/Game.dat", with_notice.clone()).unwrap();
    builder.insert(b"BasicData/Other.dat", with_notice.clone()).unwrap();
    let bytes = builder.finish().unwrap();

    let archive = Archive::with_key(bytes.clone(), b"notice").unwrap();
    for index in 0..archive.entry_count() {
        let name = text(&get(&archive.entry(index).unwrap(), "pathLossy"));
        assert_eq!(archive.read_raw(index).unwrap(), with_notice, "{name}");
        if name.ends_with("Game.dat") {
            assert_eq!(archive.read(index).unwrap(), b"the real contents");
        } else {
            assert_eq!(archive.read(index).unwrap(), with_notice, "only the data files lose it");
        }
    }

    assert_eq!(archive.rebuild().unwrap().finish().unwrap(), bytes);
}
