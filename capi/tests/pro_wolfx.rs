mod common;

use common::*;
use fenriir::*;
use fenriir_core::crypt::datadecrypt;
use std::ptr;



#[test]
fn the_pro_v1_archive_key_agrees_with_the_library() {
    for seed in 1..=3u32 {
        let mut carrier = fill(0x5CB8 + 64, seed);
        carrier[0] = 0xA0;
        carrier[19] = (16 + seed) as u8;

        unsafe {
            let mut error = slot();
            let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
            assert!(
                fenriir_pro_dxarc_key(carrier.as_ptr(), carrier.len(), &raw mut key, &raw mut error),
                "seed {seed}"
            );
            assert_eq!(error, FenriirError::Ok);

            assert_eq!(key.version, FenriirProVersion::V1);
            assert_eq!(key.crypt_version, 1000);
            let want = fenriir_core::pro::dxarc_key(&mut carrier.clone()).unwrap();
            assert_eq!(&key.key[..key.key_len], want.key.as_slice(), "seed {seed}");
            assert!(key.key_len > 0);
            assert!(!key.has_pro_key);
        }
    }

    unsafe {
        let mut error = slot();
        let mut tiny = fill(16, 9);
        tiny[0] = 0xA0;
        let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
        assert!(!fenriir_pro_dxarc_key(
            tiny.as_ptr(),
            tiny.len(),
            &raw mut key,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::ProCarrierTooSmall);
    }
}

#[test]
fn the_pro_v2_archive_key_agrees_with_the_library() {
    let mut carrier = fill(2048, 7);
    carrier[0] = 0x55;
    carrier[19] = 18;

    unsafe {
        let mut error = slot();
        let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
        assert!(fenriir_pro_dxarc_key(
            carrier.as_ptr(),
            carrier.len(),
            &raw mut key,
            &raw mut error
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(key.version, FenriirProVersion::V2);
        assert_eq!(key.crypt_version, 1010);

        let want = fenriir_core::pro::dxarc_key(&mut carrier.clone()).unwrap();
        assert_eq!(&key.key[..key.key_len], want.key.as_slice());
        assert_eq!(key.has_pro_key, want.pro_key.is_some());
        if let Some(pro_key) = want.pro_key {
            assert_eq!(key.pro_key, pro_key);
        }
    }
}

#[test]
fn the_chacha_carrier_key_comes_from_its_size_alone() {
    let mut carrier = fill(4096, 1);
    carrier[0] = 0xF1;

    unsafe {
        let mut error = slot();
        let mut key = std::mem::zeroed::<FenriirProArchiveKey>();
        assert!(fenriir_pro_dxarc_key(
            carrier.as_ptr(),
            carrier.len(),
            &raw mut key,
            &raw mut error
        ));
        assert_eq!(key.version, FenriirProVersion::Cc2);
        assert_eq!(key.crypt_version, 0xC8);
        assert_eq!(key.key_len, 64);
        assert!(!key.has_pro_key);
    }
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

#[test]
fn the_pro_protection_key_agrees_with_the_library_and_wolf_35_is_refused() {
    unsafe {
        for seed in 1..=3u32 {
            let mut data = crafted_game_dat(seed);
            let mut error = slot();
            let mut version = FenriirProVersion::V35;
            let key = take(fenriir_pro_protection_key(
                data.as_ptr(),
                data.len(),
                &raw mut version,
                &raw mut error,
            ));

            assert_eq!(error, FenriirError::Ok, "seed {seed}");
            assert_eq!(version, FenriirProVersion::V1);
            let want = fenriir_core::pro::protection_key(&mut data).unwrap().1;
            assert_eq!(key, want, "seed {seed}");
        }

        let mut error = slot();
        let mut v35 = fill(256, 1);
        v35[1] = 0x50;
        v35[5] = 0x57;
        assert!(
            take(fenriir_pro_protection_key(
                v35.as_ptr(),
                v35.len(),
                ptr::null_mut(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::ProNotRecoverable);

        let bad = fill(64, 9);
        assert!(
            take(fenriir_pro_protection_key(
                bad.as_ptr(),
                bad.len(),
                ptr::null_mut(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::ProKeyRecoveryFailed);

        assert!(fenriir_pro_validate_protection_key(b"Passw0rd".as_ptr(), 8));
        assert!(!fenriir_pro_validate_protection_key(b"has space".as_ptr(), 9));
        assert!(!fenriir_pro_validate_protection_key(ptr::null(), 0));
    }
}

#[test]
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
    // Header bytes are keystream-free, so the plain text must agree with them for the key length.
    let mut check = data.clone();
    datadecrypt::v2_0::decrypt(&mut check, [0x11, 0x22, 0x33]);
    assert_eq!(
        &check[0xF..0xF + 4],
        &4u32.to_le_bytes(),
        "the crafted file decrypts to the length we put in"
    );

    unsafe {
        let mut error = slot();
        let mut seed = 0u32;

        for kind in [FenriirUnprotectKind::CommonEvent, FenriirUnprotectKind::Other] {
            let rust_kind = match kind {
                FenriirUnprotectKind::CommonEvent => fenriir_core::pro::unprotect::Kind::CommonEvent,
                _ => fenriir_core::pro::unprotect::Kind::Other,
            };
            let mut copy = data.clone();
            let (want, want_seed) = fenriir_core::pro::unprotect::v1_dat(&mut copy, rust_kind).unwrap();

            let got = take(fenriir_pro_unprotect_v1_dat(
                data.as_ptr(),
                data.len(),
                kind as i32,
                &raw mut seed,
                &raw mut error,
            ));
            assert_eq!(error, FenriirError::Ok);
            assert_eq!(got, want);
            assert_eq!(seed, want_seed);
        }

        assert!(
            take(fenriir_pro_unprotect_v1_dat(
                data.as_ptr(),
                data.len(),
                9,
                ptr::null_mut(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::InvalidArgument);

        let project = fill(100, 3);
        let mut want = project.clone();
        fenriir_core::pro::unprotect::v1_project(&mut want, 77);
        assert_eq!(
            take(fenriir_pro_unprotect_v1_project(
                project.as_ptr(),
                project.len(),
                77,
                &raw mut error
            )),
            want
        );

        let mut want = project.clone();
        fenriir_core::pro::unprotect::v35_project(&mut want);
        assert_eq!(
            take(fenriir_pro_unprotect_v35_project(
                project.as_ptr(),
                project.len(),
                &raw mut error
            )),
            want
        );
    }
}



#[test]
fn wolfx_primitives_agree_with_the_library() {
    const KEYS: [&[u8]; 4] = [b"", b"a", b"wolfx-test-key", "\u{3042}\u{3044}".as_bytes()];

    unsafe {
        let mut error = slot();
        for key in KEYS {
            let mut blob = [0u8; 64];
            assert!(fenriir_wolfx_static_blob(
                key.as_ptr(),
                key.len(),
                blob.as_mut_ptr(),
                &raw mut error
            ));
            assert_eq!(blob, fenriir_core::wolfx::static_blob(key), "key {key:?}");
            assert_eq!(
                fenriir_wolfx_fnv1(blob.as_ptr(), blob.len()),
                fenriir_core::wolfx::fnv1(&blob)
            );
            assert_eq!(
                fenriir_wolfx_data_offset(blob.as_ptr()),
                fenriir_core::wolfx::data_offset(&blob)
            );

            for seed in [0u32, 1, 0xDEAD_BEEF] {
                let mut out = [0u8; 256];
                assert!(fenriir_wolfx_decrypt_blob(
                    seed,
                    blob.as_ptr(),
                    out.as_mut_ptr(),
                    &raw mut error
                ));
                assert_eq!(out, fenriir_core::wolfx::decrypt_blob(seed, &blob), "seed {seed:#x}");
            }
        }

        // The published FNV-1a vector, through the C function.
        assert_eq!(fenriir_wolfx_fnv1(b"foobar".as_ptr(), 6), 0xBF9C_F968);

        assert!(!fenriir_wolfx_decrypt_blob(
            1,
            ptr::null(),
            ptr::null_mut(),
            &raw mut error
        ));
        assert_eq!(error, FenriirError::NullArgument);
    }
}

#[test]
fn a_file_that_is_not_wolfx_is_refused_and_a_dictionary_without_the_answer_finds_no_key() {
    // Opens like a .wolfx file, and is not one any key opens.
    let mut file = fenriir_core::wolfx::MAGIC.to_vec();
    file.extend((0..2000u32).map(|i| (i * 31 + 7) as u8));

    unsafe {
        let mut error = slot();
        assert!(
            fenriir_wolfx_decrypt(b"nope".as_ptr(), 4, b"k".as_ptr(), 1, ptr::null(), 0, 0, &raw mut error).is_null()
        );
        assert_eq!(error, FenriirError::WolfxNotWolfx);

        let dictionary = fenriir_dictionary_new();
        assert!(fenriir_wolfx_crack(b"nope".as_ptr(), 4, dictionary, ptr::null(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::WolfxNotWolfx);

        assert!(fenriir_dictionary_add_key(
            dictionary,
            b"decoy".as_ptr(),
            5,
            &raw mut error
        ));
        assert!(fenriir_wolfx_crack(file.as_ptr(), file.len(), dictionary, ptr::null(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::WolfxNoKey);

        assert!(fenriir_wolfx_crack(file.as_ptr(), file.len(), ptr::null(), ptr::null(), &raw mut error).is_null());
        assert_eq!(error, FenriirError::NullArgument);
        fenriir_dictionary_free(dictionary);
    }
}

#[test]
fn a_dictionary_is_built_counted_and_listed() {
    unsafe {
        let mut error = slot();
        let dictionary = fenriir_dictionary_new();
        assert!(fenriir_dictionary_add_key(
            dictionary,
            b"decoy".as_ptr(),
            5,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_key(
            dictionary,
            b"wolfx-test-key".as_ptr(),
            14,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_string(
            dictionary,
            258,
            b"wrong".as_ptr(),
            5,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_string(
            dictionary,
            258,
            b"abc".as_ptr(),
            3,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_int(dictionary, 42, 999));
        assert!(fenriir_dictionary_add_int(dictionary, 42, 12345));

        let mut counts = std::mem::zeroed::<FenriirDictionaryCounts>();
        assert!(fenriir_dictionary_counts(dictionary, &raw mut counts));
        assert_eq!(
            (
                counts.keys,
                counts.string_variables,
                counts.string_values,
                counts.int_variables,
                counts.int_values
            ),
            (3, 1, 2, 1, 2)
        );

        let json: serde_json::Value =
            serde_json::from_slice(&take(fenriir_dictionary_to_json(dictionary, &raw mut error))).unwrap();
        assert_eq!(
            json["keys"].as_array().unwrap().len(),
            3,
            "the two added keys and the empty one"
        );
        assert_eq!(json["int_values"]["42"].as_array().unwrap().len(), 2);

        fenriir_dictionary_free(dictionary);
    }
}

#[test]
fn a_dictionary_is_harvested_from_decoded_map_and_common_event_files() {
    // No command here sets a variable, so the dictionary is empty - but harvesting must walk both
    // kinds of file, skip the rest, and refuse a file that does not parse.
    let map = a_map_with(false, vec![a_message(b"hello")]).dump();
    let events = wolf2_encrypt(&PRO_LOOKALIKE_EVENTS_HEADER, &some_common_events().dump());

    unsafe {
        let mut error = slot();
        let map = fenriir_decoded_load(map.as_ptr(), map.len(), FenriirFileType::Map as i32, -1, &raw mut error);
        let events = fenriir_decoded_load(
            events.as_ptr(),
            events.len(),
            FenriirFileType::CommonEvent as i32,
            -1,
            &raw mut error,
        );
        let dat = a_database().dump_dat(false);
        let dat = fenriir_decoded_load(
            dat.as_ptr(),
            dat.len(),
            FenriirFileType::Database as i32,
            -1,
            &raw mut error,
        );

        let files = [map.cast_const(), events, dat];
        let harvested = fenriir_wolfx_harvest(files.as_ptr(), files.len(), &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        assert!(!harvested.is_null());

        let mut counts = std::mem::zeroed::<FenriirDictionaryCounts>();
        assert!(fenriir_dictionary_counts(harvested, &raw mut counts));
        assert_eq!((counts.string_values, counts.int_values), (0, 0));

        let with_null = [ptr::null::<FenriirDecoded>()];
        assert!(fenriir_wolfx_harvest(with_null.as_ptr(), 1, &raw mut error).is_null());
        assert_eq!(error, FenriirError::NullArgument);

        fenriir_dictionary_free(harvested);
        fenriir_decoded_free(map);
        fenriir_decoded_free(events);
        fenriir_decoded_free(dat);
    }
}

#[test]
fn wolfx_checksums_are_validated() {
    unsafe {
        let payload = fill(100, 1);
        let bad = [0u8; 5];
        assert!(!fenriir_wolfx_validate_checksum(
            payload.as_ptr(),
            payload.len(),
            bad.as_ptr()
        ));
        assert!(!fenriir_wolfx_validate_checksum(
            payload.as_ptr(),
            payload.len(),
            ptr::null()
        ));
    }
}

// Static pre-encrypted .wolfx vector (independent of fenriir_core::wolfx encryption helpers):
// payload = fill(64, 0x42), key = b"wolfx-test-key", string_index = 258,
// magic_str = b"abc", int_index = 42, magic_int = 12345, data_offset = 823.
const WOLFX_CAPI_DATA_OFFSET: usize = 823;
#[rustfmt::skip]
const WOLFX_CAPI_VECTOR: &[u8] = &[
    87, 79, 76, 70, 88, 18, 52, 86, 120, 154, 61, 105, 212, 123, 17, 114, 119, 251, 221, 37,
    241, 117, 56, 131, 38, 225, 111, 132, 90, 38, 72, 8, 117, 1, 84, 87, 234, 237, 203, 152,
    94, 114, 20, 92, 169, 157, 48, 59, 110, 185, 231, 108, 18, 126, 176, 160, 173, 169, 204, 79,
    210, 197, 195, 0, 150, 202, 156, 116, 97, 165, 40, 83, 214, 17, 159, 84, 202, 86, 184, 216,
    229, 113, 68, 103, 154, 29, 251, 104, 206, 162, 4, 108, 25, 205, 32, 203, 30, 233, 23, 60,
    130, 174, 160, 112, 29, 25, 252, 31, 66, 117, 243, 208, 6, 122, 140, 4, 209, 21, 88, 99,
    70, 65, 143, 36, 186, 134, 168, 232, 85, 161, 116, 55, 10, 77, 235, 56, 190, 210, 116, 60,
    137, 61, 80, 155, 142, 25, 7, 12, 114, 222, 144, 0, 141, 73, 236, 47, 242, 165, 227, 160,
    246, 170, 252, 212, 65, 69, 72, 51, 246, 241, 191, 244, 42, 54, 152, 184, 197, 17, 100, 199,
    186, 253, 27, 8, 46, 2, 100, 204, 121, 109, 64, 171, 62, 73, 55, 220, 226, 14, 128, 208,
    125, 185, 28, 255, 98, 213, 19, 112, 102, 218, 236, 228, 49, 181, 120, 195, 102, 33, 175, 196,
    154, 102, 136, 72, 181, 65, 148, 151, 42, 45, 11, 216, 158, 178, 84, 156, 233, 221, 112, 123,
    174, 249, 39, 172, 82, 190, 240, 224, 237, 233, 12, 143, 18, 5, 3, 64, 214, 10, 220, 180,
    161, 229, 104, 147, 22, 81, 220, 191, 34, 149, 211, 48, 38, 154, 172, 164, 241, 117, 56, 131,
    38, 225, 111, 132, 90, 38, 72, 8, 117, 1, 84, 87, 234, 237, 203, 152, 94, 114, 20, 92,
    169, 157, 48, 59, 110, 185, 231, 108, 18, 126, 176, 160, 173, 169, 204, 79, 210, 197, 195, 0,
    150, 202, 156, 116, 97, 165, 40, 83, 214, 17, 159, 84, 202, 86, 184, 216, 229, 113, 68, 103,
    154, 29, 251, 104, 206, 162, 4, 108, 25, 205, 32, 203, 30, 233, 23, 60, 130, 174, 160, 112,
    29, 25, 252, 31, 66, 117, 243, 208, 6, 122, 140, 4, 209, 21, 88, 99, 70, 65, 143, 36,
    186, 134, 168, 232, 85, 161, 116, 55, 10, 77, 235, 56, 190, 210, 116, 60, 137, 61, 80, 155,
    142, 25, 7, 12, 114, 222, 144, 0, 141, 73, 236, 47, 242, 165, 227, 160, 246, 170, 252, 212,
    65, 69, 72, 51, 246, 241, 191, 244, 42, 54, 152, 184, 197, 17, 100, 199, 186, 253, 27, 8,
    46, 2, 100, 204, 121, 109, 64, 171, 62, 73, 55, 220, 226, 14, 128, 208, 125, 185, 28, 255,
    98, 213, 19, 112, 102, 218, 236, 228, 49, 181, 120, 195, 102, 33, 175, 196, 154, 102, 136, 72,
    181, 65, 148, 151, 42, 45, 11, 216, 158, 178, 84, 156, 233, 221, 112, 123, 174, 249, 39, 172,
    82, 190, 240, 224, 237, 233, 12, 143, 18, 5, 3, 64, 214, 10, 220, 180, 161, 229, 104, 147,
    22, 81, 220, 191, 34, 149, 211, 48, 38, 154, 172, 164, 241, 117, 56, 131, 38, 225, 111, 132,
    90, 38, 72, 8, 117, 1, 84, 87, 234, 237, 203, 152, 94, 114, 20, 92, 169, 157, 48, 59,
    110, 185, 231, 108, 18, 126, 176, 160, 173, 169, 204, 79, 210, 197, 195, 0, 150, 202, 156, 116,
    97, 165, 40, 83, 214, 17, 159, 84, 202, 86, 184, 216, 229, 113, 68, 103, 154, 29, 251, 104,
    206, 162, 4, 108, 25, 205, 32, 203, 30, 233, 23, 60, 130, 174, 160, 112, 29, 25, 252, 31,
    66, 117, 243, 208, 6, 122, 140, 4, 209, 21, 88, 99, 70, 65, 143, 36, 186, 134, 168, 232,
    85, 161, 116, 55, 10, 77, 235, 56, 190, 210, 116, 60, 137, 61, 80, 155, 142, 25, 7, 12,
    114, 222, 144, 0, 141, 73, 236, 47, 242, 165, 227, 160, 246, 170, 252, 212, 65, 69, 72, 51,
    246, 241, 191, 244, 42, 54, 152, 184, 197, 17, 100, 199, 186, 253, 27, 8, 46, 2, 100, 204,
    121, 109, 64, 171, 62, 73, 55, 220, 226, 14, 128, 208, 125, 185, 28, 255, 98, 213, 19, 112,
    102, 218, 236, 228, 49, 181, 120, 195, 102, 33, 175, 196, 154, 102, 136, 72, 181, 65, 148, 151,
    42, 45, 11, 216, 158, 178, 84, 156, 233, 221, 112, 123, 174, 249, 39, 172, 82, 190, 240, 224,
    237, 233, 12, 143, 18, 5, 3, 64, 214, 10, 220, 180, 161, 229, 104, 147, 22, 81, 220, 191,
    34, 149, 211, 48, 38, 154, 172, 164, 241, 117, 56, 131, 38, 225, 111, 132, 90, 38, 72, 8,
    117, 1, 84, 87, 234, 237, 203, 152, 94, 114, 20, 92, 169, 157, 48, 59, 110, 185, 231, 108,
    18, 126, 176, 226, 238, 237, 137, 9, 149, 141, 138, 74, 221, 134, 209, 58, 46, 245, 121, 1,
    133, 69, 202, 2, 157, 14, 225, 130, 190, 45, 25, 57, 197, 125, 154, 10, 173, 198, 97, 10,
    126, 165, 73, 161, 117, 133, 122, 82, 237, 222, 209, 2, 110, 109, 137, 105, 53, 13, 138, 170,
    125, 6, 241, 122, 174, 149, 217,
];

#[test]
#[allow(clippy::too_many_lines)]
fn wolfx_crack_and_decrypt_return_cracked_handle_and_accessors() {
    let key = b"wolfx-test-key";
    let magic_str = b"abc";
    let magic_int = 12345u32;
    let payload: Vec<u8> = (0..64u8).map(|i| i.wrapping_add(0x42)).collect();
    let enc = WOLFX_CAPI_VECTOR;

    unsafe {
        let mut error = slot();
        let dictionary = fenriir_dictionary_new();
        assert!(fenriir_dictionary_add_key(
            dictionary,
            b"decoy".as_ptr(),
            5,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_key(
            dictionary,
            key.as_ptr(),
            key.len(),
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_string(
            dictionary,
            258,
            b"wrong".as_ptr(),
            5,
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_string(
            dictionary,
            258,
            magic_str.as_ptr(),
            magic_str.len(),
            &raw mut error
        ));
        assert!(fenriir_dictionary_add_int(dictionary, 42, 999));
        assert!(fenriir_dictionary_add_int(dictionary, 42, magic_int));

        let cracked = fenriir_wolfx_crack(enc.as_ptr(), enc.len(), dictionary, ptr::null(), &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        assert!(!cracked.is_null());

        let mut len = 0;
        let got_payload = std::slice::from_raw_parts(fenriir_cracked_payload(cracked, &raw mut len), len);
        assert_eq!(got_payload, payload.as_slice());

        assert_eq!(fenriir_cracked_data_offset(cracked), WOLFX_CAPI_DATA_OFFSET);

        let got_key = std::slice::from_raw_parts(fenriir_cracked_key(cracked, &raw mut len), len);
        assert_eq!(got_key, key);

        let got_str = std::slice::from_raw_parts(fenriir_cracked_magic_str(cracked, &raw mut len), len);
        assert_eq!(got_str, magic_str);
        assert_eq!(fenriir_cracked_magic_int(cracked), magic_int);

        // Crack again using `cracked` as hint, and decrypt directly.
        let hinted = fenriir_wolfx_crack(enc.as_ptr(), enc.len(), dictionary, cracked, &raw mut error);
        assert_eq!(error, FenriirError::Ok);
        assert!(!hinted.is_null());
        fenriir_cracked_free(hinted);

        let decrypted = fenriir_wolfx_decrypt(
            enc.as_ptr(),
            enc.len(),
            key.as_ptr(),
            key.len(),
            magic_str.as_ptr(),
            magic_str.len(),
            magic_int,
            &raw mut error,
        );
        assert_eq!(error, FenriirError::Ok);
        assert!(!decrypted.is_null());
        fenriir_cracked_free(decrypted);

        // Checksum mismatch & TooShort error mappings.
        assert!(
            fenriir_wolfx_decrypt(
                enc.as_ptr(),
                enc.len(),
                key.as_ptr(),
                key.len(),
                b"wrong".as_ptr(),
                5,
                magic_int,
                &raw mut error
            )
            .is_null()
        );
        assert_eq!(error, FenriirError::WolfxChecksumMismatch);

        let mut short = fenriir_core::wolfx::MAGIC.to_vec();
        short.extend_from_slice(&[0u8; 20]);
        assert!(
            fenriir_wolfx_decrypt(
                short.as_ptr(),
                short.len(),
                key.as_ptr(),
                key.len(),
                magic_str.as_ptr(),
                magic_str.len(),
                magic_int,
                &raw mut error
            )
            .is_null()
        );
        assert_eq!(error, FenriirError::WolfxTooShort);

        // Null handle accessors & free.
        assert!(fenriir_cracked_payload(ptr::null(), &raw mut len).is_null());
        assert_eq!(fenriir_cracked_data_offset(ptr::null()), 0);
        assert!(fenriir_cracked_key(ptr::null(), &raw mut len).is_null());
        assert!(fenriir_cracked_magic_str(ptr::null(), &raw mut len).is_null());
        assert_eq!(fenriir_cracked_magic_int(ptr::null()), 0);

        fenriir_cracked_free(cracked);
        fenriir_cracked_free(ptr::null_mut());
        fenriir_dictionary_free(dictionary);
    }
}

#[test]
fn unprotect_v35_dat_and_game_dat_update_size_agree_with_library() {
    // Craft a synthetic Wolf 3.5 protected CommonEvent buffer.
    let mut v35_buf = fill(256, 0x35);
    v35_buf[1] = 0x50;
    v35_buf[5] = 0x57;
    v35_buf[12] = 0x01;
    let mut v35_enc = v35_buf.clone();
    assert!(datadecrypt::v3_5::encrypt(&mut v35_enc, datadecrypt::v3_5::FileKind::CommonEvent).is_some());

    // Craft a minimal Game.dat buffer whose size field holds `old_size - 1`.
    let old_size = 500u32;
    let mut gamedat = vec![0u8; 10]; // DEC_START
    for _ in 0..5 {
        // Bytes + Title + Number + Decrypt Key + Font: each length-prefixed (len=0)
        gamedat.extend_from_slice(&0u32.to_le_bytes());
        if gamedat.len() == 14 {
            // Bare DWORD after first Bytes field
            gamedat.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    let size_pos = gamedat.len();
    gamedat.extend_from_slice(&(old_size - 1).to_le_bytes());
    gamedat.extend_from_slice(&[0xAA; 16]);

    unsafe {
        let mut error = slot();
        let mut expected = v35_enc.clone();
        let want =
            fenriir_core::pro::unprotect::v35_dat(&mut expected, datadecrypt::v3_5::FileKind::CommonEvent).unwrap();
        let got = take(fenriir_pro_unprotect_v35_dat(
            v35_enc.as_ptr(),
            v35_enc.len(),
            FenriirFileType::CommonEvent as i32,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        assert_eq!(got, want);

        // Invalid file_type -> InvalidArgument; non-3.5 -> ProNotProtected; null -> NullArgument.
        assert!(
            take(fenriir_pro_unprotect_v35_dat(
                v35_enc.as_ptr(),
                v35_enc.len(),
                99,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::InvalidArgument);

        let plain = fill(200, 1);
        assert!(
            take(fenriir_pro_unprotect_v35_dat(
                plain.as_ptr(),
                plain.len(),
                FenriirFileType::CommonEvent as i32,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::ProNotProtected);

        assert!(
            take(fenriir_pro_unprotect_v35_dat(
                ptr::null(),
                0,
                FenriirFileType::CommonEvent as i32,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::NullArgument);

        // game_dat_update_size
        let updated = take(fenriir_pro_game_dat_update_size(
            gamedat.as_ptr(),
            gamedat.len(),
            old_size,
            &raw mut error,
        ));
        assert_eq!(error, FenriirError::Ok);
        let new_stored = u32::from_le_bytes(updated[size_pos..size_pos + 4].try_into().unwrap());
        assert_eq!(new_stored, gamedat.len() as u32 - 1);

        assert!(
            take(fenriir_pro_game_dat_update_size(
                ptr::null(),
                0,
                old_size,
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::NullArgument);
    }
}
