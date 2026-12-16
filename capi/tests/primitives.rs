mod common;

use common::*;
use fenriir::*;
use std::ptr;

fn u32s(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&chunk| u32::from_le_bytes(chunk))
        .collect()
}

#[test]
fn lzss_matches_dxlib() {
    let records = codec_records(include_bytes!("../../fixtures/dxa_lzss.bin"));
    assert_eq!(records.len(), 2);

    unsafe {
        let mut error = slot();
        for (case, (raw, pressed)) in records.iter().enumerate() {
            assert_eq!(
                take(fenriir_lzss_encode(raw.as_ptr(), raw.len(), false, &raw mut error)),
                *pressed,
                "case {case}"
            );
            assert_eq!(
                take(fenriir_lzss_decode(pressed.as_ptr(), pressed.len(), &raw mut error)),
                *raw,
                "case {case}"
            );

            let mut size = 0;
            assert!(fenriir_lzss_decoded_size(
                pressed.as_ptr(),
                pressed.len(),
                &raw mut size,
                &raw mut error
            ));
            assert_eq!(size, raw.len());
        }

        assert!(!fenriir_lzss_decoded_size([0u8; 8].as_ptr(), 8, &mut 0, &raw mut error));
        assert_eq!(error, FenriirError::DxaTruncated);
        assert!(take(fenriir_lzss_decode([0u8; 8].as_ptr(), 8, &raw mut error)).is_empty());
        assert_ne!(error, FenriirError::Ok);
    }
}

#[test]
fn huffman_matches_dxlib() {
    let records = codec_records(include_bytes!("../../fixtures/dxa_huffman.bin"));
    assert_eq!(records.len(), 2);

    unsafe {
        let mut error = slot();
        for (case, (raw, pressed)) in records.iter().enumerate() {
            assert_eq!(
                take(fenriir_huffman_encode(raw.as_ptr(), raw.len(), &raw mut error)),
                *pressed,
                "case {case}"
            );
            assert_eq!(
                take(fenriir_huffman_decode(pressed.as_ptr(), pressed.len(), &raw mut error)),
                *raw,
                "case {case}"
            );

            let mut size = 0;
            assert!(fenriir_huffman_decoded_size(
                pressed.as_ptr(),
                pressed.len(),
                &raw mut size,
                &raw mut error
            ));
            assert_eq!(size, raw.len());
        }
    }
}

#[test]
fn lz4_matches_the_reference_compressor() {
    let records = codec_records(include_bytes!("../../fixtures/lz4.bin"));
    assert!(!records.is_empty());

    unsafe {
        let mut error = slot();
        for (case, (raw, pressed)) in records.iter().enumerate() {
            let got = take(fenriir_lz4_compress(raw.as_ptr(), raw.len(), &raw mut error));
            assert_eq!(error, FenriirError::Ok);
            assert_eq!(got, *pressed, "record {case} ({} bytes)", raw.len());
            assert!(got.len() <= fenriir_lz4_compress_bound(raw.len()));
        }
    }
}

const KEY_STRINGS: [&[u8]; 6] = [
    b"a",
    b"abc",
    b"DXBDXARC",
    b"WLFRPrO!p(;s5((8P@((UFWlu$#5(=",
    b"nGui9('&1=@3#a",
    b"Ph=X3^]o2A(,1=@3#a",
];

#[test]
fn keys_and_crc_match_dxlib() {
    let v8 = include_bytes!("../../fixtures/dxa_keycreate_v8.bin");
    let v5 = include_bytes!("../../fixtures/dxa_keycreate_v5.bin");
    let crc = u32s(include_bytes!("../../fixtures/dxa_crc32.bin"));

    unsafe {
        let mut error = slot();
        for (case, source) in KEY_STRINGS.iter().enumerate() {
            assert_eq!(
                take(fenriir_key_create_v8(source.as_ptr(), source.len(), &raw mut error)),
                &v8[case * 7..case * 7 + 7],
                "{source:?}"
            );
            assert_eq!(
                take(fenriir_key_create_v5(source.as_ptr(), source.len(), &raw mut error)),
                &v5[case * 12..case * 12 + 12],
                "{source:?}"
            );
        }

        for seed in 1..=3u32 {
            let data = fill(1000, seed);
            assert_eq!(
                fenriir_crc32(data.as_ptr(), data.len()),
                crc[seed as usize - 1],
                "seed {seed}"
            );
        }
        // An empty key must not hang, as it does upstream.
        assert_eq!(take(fenriir_key_create_v5(ptr::null(), 0, &raw mut error)).len(), 12);
    }
}

#[test]
fn xoring_with_a_key_is_its_own_inverse() {
    let data = fill(300, 5);
    let key = b"some key";

    unsafe {
        let mut error = slot();
        let once = take(fenriir_key_apply(
            data.as_ptr(),
            data.len(),
            key.as_ptr(),
            key.len(),
            17,
            &raw mut error,
        ));
        assert_ne!(once, data);

        let twice = take(fenriir_key_apply(
            once.as_ptr(),
            once.len(),
            key.as_ptr(),
            key.len(),
            17,
            &raw mut error,
        ));
        assert_eq!(twice, data);

        let mut want = data;
        fenriir_core::dxa::key::apply(&mut want, key, 17);
        assert_eq!(once, want);
    }
}

#[test]
fn the_wolf_2_cipher_agrees_with_the_library_and_inverts() {
    let data = fill(500, 3);
    let seeds = [0x12u8, 0x34, 0x56];

    unsafe {
        let mut error = slot();
        let encrypted = take(fenriir_wolf2_encrypt(
            data.as_ptr(),
            data.len(),
            seeds.as_ptr(),
            &raw mut error,
        ));
        let decrypted = take(fenriir_wolf2_decrypt(
            encrypted.as_ptr(),
            encrypted.len(),
            seeds.as_ptr(),
            &raw mut error,
        ));
        assert_eq!(decrypted, data);

        let mut want = data.clone();
        fenriir_core::crypt::datadecrypt::v2_0::decrypt(&mut want, seeds);
        assert_eq!(
            take(fenriir_wolf2_decrypt(
                data.as_ptr(),
                data.len(),
                seeds.as_ptr(),
                &raw mut error
            )),
            want
        );

        assert!(
            take(fenriir_wolf2_decrypt(
                data.as_ptr(),
                data.len(),
                ptr::null(),
                &raw mut error
            ))
            .is_empty()
        );
        assert_eq!(error, FenriirError::NullArgument);
    }
}

#[test]
fn sha512_agrees_with_the_library() {
    // Wolf's variant, not FIPS 180-4: what is checked is that the C functions hand over what the
    // library computes - the hex digest and the words it is made of.
    const INPUTS: [&str; 4] = ["", "abc", "basicD1", "The quick brown fox jumps over the lazy dog"];

    unsafe {
        let mut error = slot();
        for input in INPUTS {
            let want = fenriir_core::crypt::sha512::hash(input.as_bytes());
            let digest = take(fenriir_sha512_digest(input.as_ptr(), input.len(), &raw mut error));
            assert_eq!(digest, fenriir_core::crypt::sha512::digest(&want), "input {input:?}");
            assert_eq!(digest.len(), 128);

            let mut words = [0u64; 8];
            assert!(fenriir_sha512_hash(input.as_ptr(), input.len(), words.as_mut_ptr()));
            assert_eq!(words, fenriir_core::crypt::sha512::hash(input.as_bytes()));
        }
        assert!(!fenriir_sha512_hash(ptr::null(), 0, ptr::null_mut()));
    }
}

#[test]
fn the_random_number_generators_agree_with_the_library_and_the_standards() {
    const MT_TRIPLES: [[u8; 3]; 4] = [[0, 0, 0], [1, 2, 3], [0xFF, 0x00, 0x7F], [0xAB, 0xCD, 0xEF]];

    unsafe {
        let mut error = slot();
        let next = |rng: *mut FenriirRng| {
            let mut value = 0u32;
            assert!(fenriir_rng_next(rng, &raw mut value));
            value
        };

        // The CRT's rand() seeded with 1: the sequence every MSVC program gets.
        let rng = fenriir_rng_new(FenriirRngKind::Msvc as i32, 1, &raw mut error);
        let drawn: Vec<u32> = (0..10).map(|_| next(rng)).collect();
        assert_eq!(
            drawn,
            [41, 18467, 6334, 26500, 19169, 15724, 11478, 29358, 26962, 24464]
        );
        fenriir_rng_free(rng);

        // The standard MT19937: the 10000th output of the default seed is fixed by the C++ standard.
        let rng = fenriir_rng_new(FenriirRngKind::Mt19937 as i32, 5489, &raw mut error);
        assert_eq!(next(rng), 3_499_211_612);
        let mut tenthousandth = 0;
        for _ in 1..10_000 {
            tenthousandth = next(rng);
        }
        assert_eq!(tenthousandth, 4_123_659_995);
        fenriir_rng_free(rng);

        // Wolf's own seed scrambler and xorshift32 have no reference; the C functions must give
        // what the library does.
        for triple in MT_TRIPLES {
            let seed = fenriir_gen_mt_seed(triple.as_ptr());
            assert_eq!(seed, fenriir_core::rng::gen_mt_seed(triple));

            let rng = fenriir_rng_new(FenriirRngKind::Mt19937 as i32, seed, &raw mut error);
            let mut want = fenriir_core::rng::Mt19937::new(seed);
            for draw in 0..128 {
                assert_eq!(next(rng), want.next(), "mt triple {triple:?} draw {draw}");
            }
            fenriir_rng_free(rng);
        }

        for seed in [1u32, 0x1234_5678, 0xDEAD_BEEF] {
            let rng = fenriir_rng_new(FenriirRngKind::Xorshift32 as i32, seed, &raw mut error);
            let mut want = fenriir_core::rng::XorShift32::new(seed);
            for draw in 0..16 {
                assert_eq!(next(rng), want.next(), "xorshift seed {seed:#x} draw {draw}");
            }
            fenriir_rng_free(rng);
        }
    }
}

#[test]
fn the_msvc_byte_forms_only_exist_for_the_msvc_generator() {
    unsafe {
        let mut error = slot();
        let msvc = fenriir_rng_new(FenriirRngKind::Msvc as i32, 42, &raw mut error);
        let mt = fenriir_rng_new(FenriirRngKind::Mt19937 as i32, 42, &raw mut error);

        let mut reference = fenriir_core::rng::MsvcRand::new(42);
        let (mut a, mut b) = (0u8, 0u8);
        assert!(fenriir_rng_next_u8(msvc, &raw mut a));
        assert_eq!(a, reference.next_u8());
        assert!(fenriir_rng_next_shr12(msvc, &raw mut b));
        assert_eq!(b, reference.next_shr12());

        assert!(!fenriir_rng_next_u8(mt, &raw mut a));
        assert!(!fenriir_rng_next_shr12(mt, &raw mut b));
        assert!(!fenriir_rng_next(ptr::null_mut(), &mut 0));

        assert!(fenriir_rng_new(9, 0, &raw mut error).is_null());
        assert_eq!(error, FenriirError::InvalidArgument);

        fenriir_rng_free(msvc);
        fenriir_rng_free(mt);
        fenriir_rng_free(ptr::null_mut());
    }
}

#[test]
fn an_empty_key_is_refused() {
    let data = fill(16, 5);

    unsafe {
        let mut error = slot();
        let out = take(fenriir_key_apply(
            data.as_ptr(),
            data.len(),
            [].as_ptr(),
            0,
            0,
            &raw mut error,
        ));
        assert!(out.is_empty());
        assert_eq!(error, FenriirError::InvalidArgument);
    }
}

#[test]
fn null_hooks_overflow_bound_and_null_nonzero_sha512_are_handled() {
    unsafe {
        assert!(!fenriir_set_allocator(None, None));
        fenriir_set_panic_handler(None);
        assert_eq!(fenriir_lz4_compress_bound(usize::MAX), 0);

        let mut words = [0u64; 8];
        assert!(!fenriir_sha512_hash(ptr::null(), 64, words.as_mut_ptr()));
        assert!(fenriir_sha512_hash(ptr::null(), 0, words.as_mut_ptr()));
    }
}
