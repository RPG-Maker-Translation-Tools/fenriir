//! Wolf's own ciphers, checked by what they must satisfy rather than against another program's
//! output: they are streams, so applying one twice is the identity, and a stream is the same
//! stream however the data is cut up.
//!
//! These are Wolf's variants - the AES and ChaCha20 here match no published test vector - so there
//! is nothing outside Wolf to compare them to. What shows they are right is a real game decoding
//! and re-encoding to its own bytes: `tests/real_game.rs` runs that over whatever games
//! `FENRIIR_TEST_GAME` names.

#![allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
use fenriir::crypt::{aes, chacha20, customrng::RngData, datadecrypt, dxarckey, keystream, protkey, sha512};

/// A deterministic filler: `len` bytes of a small LCG started at `seed`.
fn fill(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (s >> 16) as u8
        })
        .collect()
}

// ------------------------------------------------------------------- aes

const AES_VERSIONS: [u16; 3] = [0x14B, 0x3F2, 0x15E];

/// A round key, initialised the way every Wolf 3.3+ data file's is.
fn aes_key(crypt_version: u16) -> aes::RoundKey {
    let pwd: [u8; aes::PW_SIZE] = fill(aes::PW_SIZE, 0x11).try_into().unwrap();
    let pro_key: [u8; 4] = fill(4, 0x22).try_into().unwrap();

    let mut round_key = aes::round_key();
    aes::init_aes128(&mut round_key, &pwd, &pro_key, crypt_version);
    round_key
}

#[test]
fn aes_ctr_is_its_own_inverse() {
    for version in AES_VERSIONS {
        let plain = fill(256, 0x33);

        let mut data = plain.clone();
        aes::ctr_xcrypt(&mut data, &mut aes_key(version));
        assert_ne!(data, plain, "cv {version:#x}: the stream is not all zeroes");

        aes::ctr_xcrypt(&mut data, &mut aes_key(version));
        assert_eq!(data, plain, "cv {version:#x}");
    }
}

#[test]
fn aes_ctr_is_the_same_stream_however_it_is_cut() {
    for version in AES_VERSIONS {
        let plain = fill(200, 0x34);

        let mut whole = plain.clone();
        aes::ctr_xcrypt(&mut whole, &mut aes_key(version));

        // Block-aligned pieces, run one after the other on the same round key: its counter carries
        // on from one call to the next.
        let mut pieces = plain;
        let mut round_key = aes_key(version);
        let (head, tail) = pieces.split_at_mut(64);
        aes::ctr_xcrypt(head, &mut round_key);
        aes::ctr_xcrypt(tail, &mut round_key);

        assert_eq!(whole, pieces, "cv {version:#x}");
    }
}

// -------------------------------------------------------------- chacha20

fn chacha() -> chacha20::Cipher {
    let key: [u8; chacha20::KEY_SIZE] = fill(chacha20::KEY_SIZE, 0xC0_FFEE).try_into().unwrap();
    let nonce: [u8; chacha20::NONCE_SIZE] = fill(chacha20::NONCE_SIZE, 0xBEEF).try_into().unwrap();
    chacha20::Cipher::new(&key, &nonce)
}

#[test]
fn chacha20_is_its_own_inverse() {
    for pos in [0u64, 1, 63, 64, 65, 1000] {
        let plain = fill(300, 5);

        let mut data = plain.clone();
        chacha().apply_at(pos, &mut data);
        assert_ne!(data, plain, "pos {pos}");

        chacha().apply_at(pos, &mut data);
        assert_eq!(data, plain, "pos {pos}");
    }
}

#[test]
fn chacha20_can_be_entered_anywhere() {
    let plain = fill(500, 6);

    let mut whole = plain.clone();
    chacha().apply_at(0, &mut whole);

    // Every cut, including ones inside a 64-byte block.
    for cut in [1usize, 63, 64, 65, 200, 499] {
        let mut pieces = plain.clone();
        let (head, tail) = pieces.split_at_mut(cut);
        chacha().apply_at(0, head);
        chacha().apply_at(cut as u64, tail);
        assert_eq!(whole, pieces, "cut at {cut}");
    }
}

// ------------------------------------------------------------- keystream

/// The `(crypt_version, other, with_pro_key)` cases keys are made for.
const KEY_CASES: [(u16, bool, bool); 6] = [
    (0x14B, false, false),
    (0x15E, false, false),
    (0x14B, true, false),
    (0x3F2, true, true),
    (0x15E, true, false),
    (0x3FC, true, true),
];

const KEY_STRING: &[u8] = b"WLFRPrO!p";

fn keystream_keys() -> Vec<keystream::SpecialKey> {
    let pw: [u8; 15] = fill(15, 0x44).try_into().unwrap();
    let pro_key: [u8; 4] = fill(4, 0x55).try_into().unwrap();

    KEY_CASES
        .iter()
        .map(|(cv, other, with_pro_key)| {
            let mut key = keystream::special_key();
            let pro = if *with_pro_key { Some(&pro_key) } else { None };
            keystream::init_key(&mut key, *cv, &pw, pro, *other, KEY_STRING);
            key
        })
        .collect()
}

#[test]
fn the_archive_keystream_is_its_own_inverse() {
    const STARTS: [i64; 7] = [0, 1, 255, 256, 65535, 65536, 100_000];

    for (case, key) in keystream_keys().iter().enumerate() {
        let version = KEY_CASES[case].0;
        for start in STARTS {
            let plain = fill(300, 0x66);

            let mut data = plain.clone();
            keystream::apply(key, &mut data, start, version);
            assert_ne!(data, plain, "case {:?} start {start}", KEY_CASES[case]);

            keystream::apply(key, &mut data, start, version);
            assert_eq!(data, plain, "case {:?} start {start}", KEY_CASES[case]);
        }
    }
}

#[test]
fn the_archive_keystream_is_the_same_stream_however_it_is_cut() {
    for (case, key) in keystream_keys().iter().enumerate() {
        let version = KEY_CASES[case].0;
        let plain = fill(700, 0x67);

        let mut whole = plain.clone();
        keystream::apply(key, &mut whole, 1000, version);

        // Cuts either side of the 256-byte period the stream is built from.
        for cut in [1usize, 255, 256, 257, 512, 699] {
            let mut pieces = plain.clone();
            let (head, tail) = pieces.split_at_mut(cut);
            keystream::apply(key, head, 1000, version);
            keystream::apply(key, tail, 1000 + cut as i64, version);
            assert_eq!(whole, pieces, "case {:?} cut at {cut}", KEY_CASES[case]);
        }
    }
}

// ----------------------------------------------------------- datadecrypt

#[test]
fn the_wolf_3_3_stream_is_its_own_inverse() {
    for seed in [0u32, 1, 0xDEAD_BEEF] {
        let plain = fill(256, 0x99);

        let mut data = plain.clone();
        datadecrypt::v3_3::rng_decrypt(&mut data, seed);
        assert_ne!(data, plain, "seed {seed:#x}");

        datadecrypt::v3_3::rng_decrypt(&mut data, seed);
        assert_eq!(data, plain, "seed {seed:#x}");
    }
}

#[test]
fn datadecrypt_v3_5_rejects_unprotected() {
    let mut data = fill(512, 0xAA);
    data[1] = 0x50;
    data[5] = 0x56; // one short of the ProV3 marker
    assert!(datadecrypt::v3_5::decrypt(&mut data, datadecrypt::v3_5::FileKind::GameDat).is_none());
}

#[test]
fn dyn_salt_rejects_short_input() {
    assert!(sha512::calc_dyn_salt(&[0; 0x10]).is_none());
    assert!(sha512::calc_dyn_salt(&[0; 0x11]).is_some());
}

// -------------------------------------------------------------- dxarckey

#[test]
fn the_chacha_archive_key_depends_on_the_size_alone() {
    let key = dxarckey::cc2::calc_key(4096);
    assert_eq!(key.len(), 64);
    assert_eq!(key, dxarckey::cc2::calc_key(4096));
    assert_ne!(key, dxarckey::cc2::calc_key(4097));
}

#[test]
fn pro_key_splits_at_the_nul() {
    let mut rd = Box::new(RngData::new());
    let mut data = fill(4096, 1);
    data[7] = 3;

    let buf = dxarckey::v2::calc_key(&mut data, &mut rd).unwrap();
    let split = dxarckey::ProKey::split(&buf);

    // key || 0 || 4 pro-key bytes
    assert_eq!(split.key.len() + 1 + 4, buf.len());
    assert!(!split.key.contains(&0));
    assert_eq!(split.pro_key.unwrap()[..], buf[split.key.len() + 1..]);
}

// --------------------------------------------------------------- protkey

#[test]
fn protkey_finds_nothing_in_random_data() {
    let mut rd = Box::new(RngData::new());
    for seed in 1..=2u32 {
        let mut data = fill(2048, seed);
        data[7] = 3;
        assert!(protkey::calc_key(&mut data, &mut rd).is_none(), "seed {seed}");
    }
}

#[test]
fn protkey_finds_a_password_that_was_laid_out_the_way_wolf_lays_it_out() {
    // The encrypted-key blob repeats the password with a counter added in, one block at a time.
    for pwd in [&b"Passw0rd"[..], b"0123456789ABCDEF"] {
        let mut blob = [0u8; protkey::ENCRYPTED_KEY_SIZE];
        for (i, b) in blob.iter_mut().enumerate() {
            *b = (i / pwd.len()) as u8 + pwd[i % pwd.len()];
        }

        let found = protkey::find_key(&blob).expect("a password of 8 or more bytes is found");
        assert_eq!(found.as_slice(), pwd);
    }

    // Shorter than the minimum key length, so there is nothing to find.
    let mut blob = [0u8; protkey::ENCRYPTED_KEY_SIZE];
    for (i, b) in blob.iter_mut().enumerate() {
        *b = (i / 3) as u8 + b"abc"[i % 3];
    }
    assert!(protkey::find_key(&blob).is_none());
}

#[test]
fn custom_rng_zero_seeds_use_fallback_constants() {
    let mut rd = Box::new(RngData::new());
    rd.seed1 = 0;
    assert_ne!(fenriir::crypt::customrng::custom_rng2(&mut rd), 0);
    rd.seed2 = 0;
    assert_ne!(fenriir::crypt::customrng::custom_rng3(&mut rd), 0);
}

#[test]
fn keystream_empty_salt_and_v35_init_key_produces_working_keystream() {
    assert_eq!(keystream::calc_salt(&[]), [0u8; keystream::SALT_SIZE]);
    let mut ks = [0u8; keystream::KEY_SIZE];
    keystream::init_key(&mut ks, 0x3FC, &[0xFF; 15], None, true, b"key");
    assert_ne!(ks, [0u8; keystream::KEY_SIZE]);

    let orig = *b"hello world!1234";
    let mut buf = orig;
    keystream::apply(&ks, &mut buf, 0, 0x3FC);
    assert_ne!(buf, orig);
    keystream::apply(&ks, &mut buf, 0, 0x3FC);
    assert_eq!(buf, orig);
}

#[test]
fn datadecrypt_short_buffers_and_v35_common_event() {
    let mut rd = Box::new(RngData::new());
    assert!(datadecrypt::v3_3::init(&mut [0u8; 5], datadecrypt::DEFAULT_SEEDS).is_none());
    assert!(datadecrypt::v3_3::encrypt(&mut [0u8; 5], &mut rd, datadecrypt::DEFAULT_SEEDS).is_none());

    assert!(datadecrypt::v3_5::decrypt(&mut [0u8; 10], datadecrypt::v3_5::FileKind::CommonEvent).is_none());
    let mut ce = fill(256, 4);
    ce[1] = 0x50;
    ce[5] = 0x57;
    assert!(datadecrypt::v3_5::decrypt(&mut ce, datadecrypt::v3_5::FileKind::CommonEvent).is_some());
}

#[test]
fn pro_key_split_without_nul_and_empty_protkey_validate() {
    let mut no_nul = fenriir::crypt::KeyBuf::new();
    for b in b"plainkey" {
        no_nul.push(*b);
    }
    let split = dxarckey::ProKey::split(&no_nul);
    assert_eq!(split.key.as_slice(), b"plainkey");
    assert_eq!(split.pro_key, None);

    assert!(!protkey::validate_key(b"", &[0u8; protkey::ENCRYPTED_KEY_SIZE]));
}
