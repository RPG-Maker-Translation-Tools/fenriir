//! The primitives, through the wasm API: the codecs and key derivation against DxLib's and the
//! reference LZ4's vectors, the standard generators against their standards, and Wolf's own ciphers
//! against the library - they have no reference outside Wolf.
#![cfg(target_arch = "wasm32")]

mod common;

use common::*;
use fenriir_wasm::{
    Rng, RngKind, crc32, gen_mt_seed, huffman_decode, huffman_decoded_size, huffman_encode, key_apply, key_create_v5,
    key_create_v8, lz4_compress, lz4_compress_bound, lzss_decode, lzss_decoded_size, lzss_encode, sha512,
    sha512_digest, version, wolf2_decrypt, wolf2_encrypt,
};
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn lzss_matches_dxlib() {
    let records = codec_records(include_bytes!("../../fixtures/dxa_lzss.bin"));
    assert_eq!(records.len(), 2);

    for (case, (raw, pressed)) in records.iter().enumerate() {
        assert_eq!(lzss_encode(raw, None), *pressed, "case {case}");
        assert_eq!(lzss_encode(raw, Some(false)), *pressed, "case {case}");
        assert_eq!(lzss_decode(pressed).unwrap(), *raw, "case {case}");
        assert_eq!(lzss_decoded_size(pressed).unwrap(), raw.len());

        // The harder search still makes a stream that decodes to the same thing.
        assert_eq!(lzss_decode(&lzss_encode(raw, Some(true))).unwrap(), *raw);
    }

    assert_eq!(code_of(lzss_decoded_size(&[0u8; 4])), "DxaTruncated");
    assert!(code_of(lzss_decode(&[0u8; 8])).starts_with("Dxa"));
}

#[wasm_bindgen_test]
fn huffman_matches_dxlib() {
    let records = codec_records(include_bytes!("../../fixtures/dxa_huffman.bin"));
    assert_eq!(records.len(), 2);

    for (case, (raw, pressed)) in records.iter().enumerate() {
        assert_eq!(huffman_encode(raw), *pressed, "case {case}");
        assert_eq!(huffman_decode(pressed).unwrap(), *raw, "case {case}");
        assert_eq!(huffman_decoded_size(pressed).unwrap(), raw.len());
    }
    assert!(code_of(huffman_decode(&[0u8; 3])).starts_with("Dxa"));
}

#[wasm_bindgen_test]
#[allow(
    clippy::assert_is_empty,
    reason = "The assertion directly expresses expected emptiness."
)]
fn lz4_matches_the_reference_compressor() {
    let records = codec_records(include_bytes!("../../fixtures/lz4.bin"));
    assert!(!records.is_empty());

    for (case, (raw, pressed)) in records.iter().enumerate() {
        let got = lz4_compress(raw);
        assert_eq!(got, *pressed, "record {case} ({} bytes)", raw.len());
        assert!(got.len() <= lz4_compress_bound(raw.len()));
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

#[wasm_bindgen_test]
fn keys_and_crc_match_dxlib() {
    let v8 = include_bytes!("../../fixtures/dxa_keycreate_v8.bin");
    let v5 = include_bytes!("../../fixtures/dxa_keycreate_v5.bin");
    let crc = u32s(include_bytes!("../../fixtures/dxa_crc32.bin"));

    for (case, source) in KEY_STRINGS.iter().enumerate() {
        assert_eq!(key_create_v8(source), &v8[case * 7..case * 7 + 7], "{source:?}");
        assert_eq!(key_create_v5(source), &v5[case * 12..case * 12 + 12], "{source:?}");
    }

    for seed in 1..=3u32 {
        assert_eq!(crc32(&fill(1000, seed)), crc[seed as usize - 1], "seed {seed}");
    }
    // An empty key string must not hang, as it does upstream.
    assert_eq!(key_create_v5(&[]).len(), 12);
}

#[wasm_bindgen_test]
fn xoring_with_a_key_is_its_own_inverse() {
    let data = fill(300, 5);
    let key = b"some key";

    let once = key_apply(&data, key, 17.0).unwrap();
    assert_ne!(once, data);
    assert_eq!(key_apply(&once, key, 17.0).unwrap(), data);

    let mut want = data.clone();
    fenriir::dxa::key::apply(&mut want, key, 17);
    assert_eq!(once, want);

    assert_eq!(code_of(key_apply(&data, b"", 0.0)), "InvalidArgument");
    assert_eq!(code_of(key_apply(&data, key, -1.0)), "InvalidArgument");
    assert_eq!(code_of(key_apply(&data, key, 0.5)), "InvalidArgument");
    assert_eq!(code_of(key_apply(&data, key, f64::INFINITY)), "InvalidArgument");
}

#[wasm_bindgen_test]
fn the_wolf_2_cipher_agrees_with_the_library_and_inverts() {
    let data = fill(500, 3);
    let seeds = [0x12u8, 0x34, 0x56];

    let encrypted = wolf2_encrypt(&data, &seeds).unwrap();
    assert_eq!(wolf2_decrypt(&encrypted, &seeds).unwrap(), data);

    let mut want = data.clone();
    fenriir::crypt::datadecrypt::v2_0::decrypt(&mut want, seeds);
    assert_eq!(wolf2_decrypt(&data, &seeds).unwrap(), want);

    assert_eq!(code_of(wolf2_decrypt(&data, &seeds[..2])), "InvalidArgument");
    assert_eq!(code_of(wolf2_encrypt(&data, &[0; 4])), "InvalidArgument");
}

#[wasm_bindgen_test]
fn sha512_agrees_with_the_library() {
    // Wolf's variant, not FIPS 180-4: what is checked is that the wasm functions hand over what the
    // library computes - the hex digest and the words it is made of.
    for input in ["", "abc", "basicD1", "The quick brown fox jumps over the lazy dog"] {
        let want = fenriir::crypt::sha512::hash(input.as_bytes());
        assert_eq!(sha512(input.as_bytes()), want, "input {input:?}");
        assert_eq!(
            sha512_digest(input.as_bytes()).as_bytes(),
            fenriir::crypt::sha512::digest(&want),
            "input {input:?}"
        );
        assert_eq!(sha512_digest(input.as_bytes()).len(), 128);
    }
}

#[wasm_bindgen_test]
fn the_random_number_generators_agree_with_the_library_and_the_standards() {
    const MT_TRIPLES: [[u8; 3]; 4] = [[0, 0, 0], [1, 2, 3], [0xFF, 0x00, 0x7F], [0xAB, 0xCD, 0xEF]];

    // The CRT's rand() seeded with 1: the sequence every MSVC program gets.
    let mut rng = Rng::new(RngKind::Msvc, 1);
    let drawn: Vec<u32> = (0..10).map(|_| rng.next_value()).collect();
    assert_eq!(
        drawn,
        [41, 18467, 6334, 26500, 19169, 15724, 11478, 29358, 26962, 24464]
    );

    // The standard MT19937: the 10000th output of the default seed is fixed by the C++ standard.
    let mut rng = Rng::new(RngKind::Mt19937, 5489);
    assert_eq!(rng.next_value(), 3_499_211_612);
    let mut tenthousandth = 0;
    for _ in 1..10_000 {
        tenthousandth = rng.next_value();
    }
    assert_eq!(tenthousandth, 4_123_659_995);

    // Wolf's own seed scrambler and xorshift32 have no reference; the wasm functions must give what
    // the library does.
    for triple in MT_TRIPLES {
        let seed = gen_mt_seed(&triple).unwrap();
        assert_eq!(seed, fenriir::rng::gen_mt_seed(triple));

        let mut rng = Rng::new(RngKind::Mt19937, seed);
        let mut want = fenriir::rng::Mt19937::new(seed);
        for draw in 0..128 {
            assert_eq!(rng.next_value(), want.next(), "mt triple {triple:?} draw {draw}");
        }
    }

    for seed in [1u32, 0x1234_5678, 0xDEAD_BEEF] {
        let mut rng = Rng::new(RngKind::XorShift32, seed);
        let mut want = fenriir::rng::XorShift32::new(seed);
        for draw in 0..16 {
            assert_eq!(rng.next_value(), want.next(), "xorshift seed {seed:#x} draw {draw}");
        }
    }

    assert_eq!(code_of(gen_mt_seed(&[1, 2])), "InvalidArgument");
}

#[wasm_bindgen_test]
fn the_msvc_byte_forms_only_exist_for_the_msvc_generator() {
    let mut msvc = Rng::new(RngKind::Msvc, 42);
    let mut mt = Rng::new(RngKind::Mt19937, 42);

    let mut reference = fenriir::rng::MsvcRand::new(42);
    assert_eq!(msvc.next_u8().unwrap(), reference.next_u8());
    assert_eq!(msvc.next_shr12().unwrap(), reference.next_shr12());

    assert_eq!(code_of(mt.next_u8()), "InvalidArgument");
    assert_eq!(code_of(mt.next_shr12()), "InvalidArgument");
    assert_eq!(code_of(Rng::new(RngKind::XorShift32, 1).next_u8()), "InvalidArgument");
}

#[wasm_bindgen_test]
fn the_version_is_the_crates() {
    assert_eq!(version(), env!("CARGO_PKG_VERSION"));
}
