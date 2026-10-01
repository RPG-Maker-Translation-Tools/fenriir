//! Wolf Pro and `.wolfx`, through the wasm API. There is no Wolf Pro game and no `.wolfx` file in this
//! repository to check the ciphers against - a real Pro game opening is what does that - so what is
//! checked is that the wasm functions hand over what the library computes, and the failure modes.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Fixtures use bounded values, intentional wire bytes and descriptive format names."
)]
#![cfg(target_arch = "wasm32")]

mod common;

use common::*;
use fenriir::{crypt::datadecrypt, pro::unprotect};
use fenriir_wasm::{
    Decoded, Dictionary, FileType, UnprotectKind, pro_dxarc_key, pro_game_dat_update_size, pro_protection_key,
    pro_unprotect_v1_dat, pro_unprotect_v1_project, pro_unprotect_v35_dat, pro_unprotect_v35_project,
    pro_validate_protection_key, wolfx_data_offset, wolfx_decrypt, wolfx_decrypt_blob, wolfx_fnv1, wolfx_static_blob,
    wolfx_validate_checksum,
};
use wasm_bindgen_test::wasm_bindgen_test;

// ----------------------------------------------------------------------------------- Wolf Pro

#[wasm_bindgen_test]
fn the_pro_v1_archive_key_agrees_with_the_library() {
    for seed in 1..=3u32 {
        let mut carrier = fill(0x5CB8 + 64, seed);
        carrier[0] = 0xA0;
        carrier[19] = (16 + seed) as u8;

        let key = pro_dxarc_key(&carrier).unwrap();
        assert_eq!(text(&get(&key, "version")), "v1");
        assert_eq!(number(&get(&key, "cryptVersion")), 1000.0);
        let want = fenriir::pro::dxarc_key(&mut carrier.clone()).unwrap();
        assert_eq!(uint8(&get(&key, "key")), want.key.as_slice(), "seed {seed}");
        assert!(get(&key, "proKey").is_undefined());
    }

    let mut tiny = fill(16, 9);
    tiny[0] = 0xA0;
    assert_eq!(code_of(pro_dxarc_key(&tiny)), "ProCarrierTooSmall");
}

#[wasm_bindgen_test]
fn the_chacha_carrier_key_comes_from_its_size_alone() {
    let mut carrier = fill(4096, 1);
    carrier[0] = 0xF1;

    let key = pro_dxarc_key(&carrier).unwrap();
    assert_eq!(text(&get(&key, "version")), "cc2");
    assert_eq!(number(&get(&key, "cryptVersion")), f64::from(0xC8));
    assert_eq!(uint8(&get(&key, "key")).len(), 64);
}

fn crafted_game_dat(seed: u32) -> Vec<u8> {
    const SIZE: usize = 1024;

    let s0 = seed as u8;
    let s8 = (seed * 7 + 1) as u8;
    let s6 = (seed * 13 + 2) as u8;

    let mut stream = vec![0u8; SIZE];
    stream[0] = s0;
    stream[8] = s8;
    stream[6] = s6;
    datadecrypt::v2_0::decrypt(&mut stream, [s0, s8, s6]);

    let mut plain = fill(SIZE, seed + 100);
    plain[0xF..0xF + 4].copy_from_slice(&(8 + seed).to_le_bytes());

    let mut data: Vec<u8> = plain.iter().zip(&stream).map(|(a, b)| a ^ b).collect();
    data[0] = s0;
    data[8] = s8;
    data[6] = s6;
    data
}

#[wasm_bindgen_test]
fn the_pro_protection_key_agrees_with_the_library_and_wolf_35_is_refused() {
    for seed in 1..=3u32 {
        let found = pro_protection_key(&crafted_game_dat(seed)).unwrap();
        assert_eq!(text(&get(&found, "version")), "v1");
        let want = fenriir::pro::protection_key(&mut crafted_game_dat(seed)).unwrap().1;
        assert_eq!(uint8(&get(&found, "key")), want, "seed {seed}");
    }

    let mut v35 = fill(256, 1);
    v35[1] = 0x50;
    v35[5] = 0x57;
    assert_eq!(code_of(pro_protection_key(&v35)), "ProNotRecoverable");
    assert_eq!(code_of(pro_protection_key(&fill(64, 9))), "ProKeyRecoveryFailed");

    assert!(pro_validate_protection_key(b"Passw0rd"));
    assert!(!pro_validate_protection_key(b"has space"));
}

#[wasm_bindgen_test]
fn unprotecting_agrees_with_the_library() {
    // Data as the protection wrote it: the key length sits at 0xF *after* decrypting with seeds taken
    // from header bytes 0, 3 and 9 - the same stream the cipher XORs, so encrypt a crafted plain text.
    let mut plain = fill(512, 7);
    plain[0xF..0xF + 4].copy_from_slice(&4u32.to_le_bytes());
    let mut data = plain.clone();
    datadecrypt::v2_0::encrypt(&mut data, [0x11, 0x22, 0x33]);
    data[0] = 0x11;
    data[3] = 0x22;
    data[9] = 0x33;

    for (kind, rust_kind) in [
        (UnprotectKind::CommonEvent, unprotect::Kind::CommonEvent),
        (UnprotectKind::Other, unprotect::Kind::Other),
    ] {
        let mut copy = data.clone();
        let (want, want_seed) = unprotect::v1_dat(&mut copy, rust_kind).unwrap();

        let got = pro_unprotect_v1_dat(&data, kind).unwrap();
        assert_eq!(uint8(&get(&got, "data")), want);
        assert_eq!(number(&get(&got, "projectSeed")) as u32, want_seed);
    }

    let project = fill(100, 3);
    let mut want = project.clone();
    unprotect::v1_project(&mut want, 77);
    assert_eq!(pro_unprotect_v1_project(&project, 77), want);

    let mut want = project.clone();
    unprotect::v35_project(&mut want);
    assert_eq!(pro_unprotect_v35_project(&project), want);

    // The Wolf 3.5 data decryption and the size fix agree with the library whatever it answers.
    let sample = fill(300, 11);
    let mut copy = sample.clone();
    match unprotect::v35_dat(&mut copy, fenriir::rpg::coder::FileType::GameDat.pro_v3_kind()) {
        Ok(want) => assert_eq!(pro_unprotect_v35_dat(&sample, FileType::GameDat).unwrap(), want),
        Err(_) => assert!(code_of(pro_unprotect_v35_dat(&sample, FileType::GameDat)).starts_with("Pro")),
    }

    let mut copy = sample.clone();
    match unprotect::game_dat_update_size(&mut copy, 10) {
        Ok(()) => assert_eq!(pro_game_dat_update_size(&sample, 10).unwrap(), copy),
        Err(_) => assert!(code_of(pro_game_dat_update_size(&sample, 10)).starts_with("Pro")),
    }
}

// ------------------------------------------------------------------------------------ .wolfx

#[wasm_bindgen_test]
fn wolfx_primitives_agree_with_the_library() {
    const KEYS: [&[u8]; 4] = [b"", b"a", b"wolfx-test-key", "\u{3042}\u{3044}".as_bytes()];

    for key in KEYS {
        let blob = wolfx_static_blob(key);
        assert_eq!(blob, fenriir::wolfx::static_blob(key), "key {key:?}");
        assert_eq!(wolfx_fnv1(&blob), fenriir::wolfx::fnv1(&blob));
        assert_eq!(
            wolfx_data_offset(&blob).unwrap(),
            fenriir::wolfx::data_offset(blob.as_slice().try_into().unwrap())
        );

        for seed in [0u32, 1, 0xDEAD_BEEF] {
            assert_eq!(
                wolfx_decrypt_blob(seed, &blob).unwrap(),
                fenriir::wolfx::decrypt_blob(seed, blob.as_slice().try_into().unwrap()),
                "seed {seed:#x}"
            );
        }
    }

    // The published FNV-1a vector.
    assert_eq!(wolfx_fnv1(b"foobar"), 0xBF9C_F968);

    let blob = wolfx_static_blob(b"k");
    assert_eq!(code_of(wolfx_decrypt_blob(1, &blob[..10])), "InvalidArgument");
    assert_eq!(code_of(wolfx_data_offset(&[0; 3])), "InvalidArgument");
}

#[wasm_bindgen_test]
fn a_file_that_is_not_wolfx_is_refused_and_a_dictionary_without_the_answer_finds_no_key() {
    // Opens like a .wolfx file, and is not one any key opens.
    let mut file = fenriir::wolfx::MAGIC.to_vec();
    file.extend((0..2000u32).map(|i| (i * 31 + 7) as u8));

    assert_eq!(code_of(wolfx_decrypt(b"nope", b"k", b"", 0)), "WolfxNotWolfx");
    assert_eq!(code_of(Dictionary::new().crack(b"nope")), "WolfxNotWolfx");

    let mut dictionary = Dictionary::new();
    dictionary.add_key(b"decoy");
    assert_eq!(code_of(dictionary.crack(&file)), "WolfxNoKey");
}

#[wasm_bindgen_test]
fn a_dictionary_is_built_counted_and_listed() {
    let mut dictionary = Dictionary::new();
    dictionary.add_key(b"decoy");
    dictionary.add_key(b"wolfx-test-key");
    dictionary.add_string(258, b"wrong");
    dictionary.add_string(258, b"abc");
    dictionary.add_int(42, 999);
    dictionary.add_int(42, 12345);

    let counts = dictionary.counts();
    assert_eq!(
        [
            number(&get(&counts, "keys")),
            number(&get(&counts, "stringVariables")),
            number(&get(&counts, "stringValues")),
            number(&get(&counts, "intVariables")),
            number(&get(&counts, "intValues")),
        ],
        [3.0, 1.0, 2.0, 1.0, 2.0]
    );

    let object = dictionary.to_object().unwrap();
    assert_eq!(len(&get(&object, "keys")), 3, "the two added keys and the empty one");
    assert_eq!(len(&get(&get(&object, "intValues"), "42")), 2);
    assert_eq!(len(&get(&get(&object, "stringValues"), "258")), 2);
}

#[wasm_bindgen_test]
fn a_dictionary_is_harvested_from_decoded_map_and_common_event_files_and_nothing_else() {
    let map = a_map_with(
        false,
        vec![a_message(b"hello"), set_string(1, b"x"), set_variable(2, 3)],
    )
    .dump();
    let events = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &some_common_events().dump());
    let database = a_database().dump_dat(false);

    let mut dictionary = Dictionary::new();
    dictionary
        .add_file(&Decoded::new(&map, FileType::Map, None).unwrap())
        .unwrap();
    dictionary
        .add_file(&Decoded::new(&events, FileType::CommonEvent, None).unwrap())
        .unwrap();
    dictionary
        .add_file(&Decoded::new(&database, FileType::DataBase, None).unwrap())
        .unwrap();

    let counts = dictionary.counts();
    assert_eq!(number(&get(&counts, "stringValues")), 1.0);
    assert_eq!(number(&get(&counts, "intValues")), 1.0);
    assert_eq!(number(&get(&counts, "keys")), 1.0, "only the empty key");
}

#[wasm_bindgen_test]
fn wolfx_checksums_are_validated() {
    let payload = fill(100, 1);
    assert!(!wolfx_validate_checksum(&payload, &[0u8; 5]).unwrap());
    assert_eq!(code_of(wolfx_validate_checksum(&payload, &[0u8; 4])), "InvalidArgument");
}
