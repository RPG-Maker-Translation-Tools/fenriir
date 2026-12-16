use fenriir::{
    crypt::datadecrypt,
    error::ProError,
    pro::{self, unprotect},
};

/// The deterministic filler the harness uses.
fn fill(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (s >> 16) as u8
        })
        .collect()
}

#[test]
fn dxarc_key_v1_is_read_from_the_carrier() {
    let mut keys = Vec::new();
    for seed in 1..=3u32 {
        let carrier_of = || {
            let mut carrier = fill(0x5CB8 + 64, seed);
            carrier[0] = 0xA0;
            carrier[19] = (16 + seed) as u8;
            carrier
        };

        let key = pro::dxarc_key(&mut carrier_of()).unwrap_or_else(|e| panic!("seed {seed}: {e}"));

        assert_eq!(key.version, pro::ProVersion::V1);
        assert_eq!(key.crypt_version, 1000);
        assert!(!key.key.as_slice().is_empty(), "seed {seed}");
        assert_eq!(
            key,
            pro::dxarc_key(&mut carrier_of()).unwrap(),
            "seed {seed}: it is a function of the file"
        );
        keys.push(key.key.as_slice().to_vec());
    }
    assert!(
        keys[0] != keys[1] && keys[1] != keys[2],
        "different carriers, different keys"
    );

    // A carrier below the minimum size yields nothing.
    let mut tiny = fill(16, 9);
    tiny[0] = 0xA0;
    assert_eq!(pro::dxarc_key(&mut tiny).unwrap_err(), ProError::CarrierTooSmall);
}

#[test]
fn dxarc_key_dispatches_on_the_first_byte() {
    // 0xF1 selects the ChaCha20 variant, whose key comes from the file's size alone.
    let mut carrier = fill(4096, 1);
    carrier[0] = 0xF1;

    let key = pro::dxarc_key(&mut carrier).unwrap();
    assert_eq!(key.version, pro::ProVersion::Cc2);
    assert_eq!(key.crypt_version, 0xC8);
    assert_eq!(key.key.len(), 64);
    assert_eq!(key.pro_key, None);
}

/// A `Game.dat` whose decrypted key-length field is `8 + seed`.
fn crafted_game_dat(seed: u32) -> Vec<u8> {
    const SIZE: usize = 1024;
    const KEY_LEN_OFFSET: usize = 0xF;

    let s0 = seed as u8;
    let s8 = (seed * 7 + 1) as u8;
    let s6 = (seed * 13 + 2) as u8;

    // The keystream, as decrypting a buffer of zeroes with those seeds yields it.
    let mut stream = vec![0u8; SIZE];
    stream[0] = s0;
    stream[8] = s8;
    stream[6] = s6;
    datadecrypt::v2_0::decrypt(&mut stream, [s0, s8, s6]);

    let mut plain = fill(SIZE, seed + 100);
    let key_len = 8 + seed;
    plain[KEY_LEN_OFFSET..KEY_LEN_OFFSET + 4].copy_from_slice(&key_len.to_le_bytes());

    let mut data: Vec<u8> = plain.iter().zip(&stream).map(|(a, b)| a ^ b).collect();
    data[0] = s0;
    data[8] = s8;
    data[6] = s6;
    data
}

#[test]
fn protection_key_v1_has_the_length_the_file_declares() {
    for seed in 1..=3u32 {
        let (version, key) =
            pro::protection_key(&mut crafted_game_dat(seed)).unwrap_or_else(|e| panic!("seed {seed}: {e}"));

        assert_eq!(version, pro::ProVersion::V1);
        assert_eq!(key.len(), (8 + seed) as usize, "seed {seed} key length");
    }

    // A file whose length field is out of range yields nothing.
    let mut bad = fill(64, 9);
    assert_eq!(pro::protection_key(&mut bad).unwrap_err(), ProError::KeyRecoveryFailed);
}

#[test]
fn wolf_35_protection_keys_are_refused() {
    let mut data = fill(256, 1);
    data[1] = 0x50;
    data[5] = 0x57;

    assert_eq!(pro::protection_key(&mut data).unwrap_err(), ProError::NotRecoverable);
}

#[test]
fn find_k_recovers_a_k_value_at_the_start_of_the_range() {
    let (key, salt, k) = (b"somekey".as_slice(), b"basicD1".as_slice(), [0x20u8; 4]);
    let msg: Vec<u8> = key.iter().chain(&k).chain(salt).copied().collect();
    let hash = fenriir::crypt::sha512::digest(&fenriir::crypt::sha512::hash(&msg));

    assert_eq!(pro::find_k(&hash, key, salt), Some(k));
}

#[test]
fn find_k_in_file_reads_the_hash_and_salt_off_a_decrypted_buffer() {
    use datadecrypt::v3_5::FileKind;

    let (key, k) = (b"somekey".as_slice(), [0x20u8; 4]);
    let msg: Vec<u8> = key
        .iter()
        .chain(&k)
        .chain(FileKind::GameDat.static_salt())
        .copied()
        .collect();
    let hash = fenriir::crypt::sha512::digest(&fenriir::crypt::sha512::hash(&msg));

    let mut data = fill(200, 3);
    data[15..143].copy_from_slice(&hash);

    assert_eq!(pro::find_k_in_file(&data, FileKind::GameDat, key), Some(k));
}

/// Slow: the real `K` is nowhere near the start of the search range, so this is the ~17 million
/// hashes `find_k`'s doc comment promises. Run explicitly: `cargo test --release -- --ignored`.
///
/// The hash is lifted straight from a genuine 3.711 Pro export, protect key `aboba`. `K` here is
/// brute-forced, not the `3f 55 24 58` a live debugger capture had recorded against this same
/// hash in an earlier investigation - that value never actually reproduces this hash (checked by
/// direct computation) and was a transcription slip between two things captured at different
/// moments, not a real pairing. `K = 41 3f 35 28` is the one this test uses.
#[test]
#[ignore = "slow: ~17M hashes, run with --release --ignored"]
fn find_k_recovers_the_real_k_for_a_genuine_wolf_35_file() {
    let stored_hash: &[u8; 128] = b"6f94daf9699ccd5ab31db946c9a76f5bc579563bfba8e993ffa0dbee37e77f47b5134f44ecdeeafa6cb88f562f3f4d409e97a2b8359fc5db265fc259302c389a";

    assert_eq!(
        pro::find_k(stored_hash, b"aboba", b"basicD1"),
        Some([0x41, 0x3f, 0x35, 0x28])
    );
}

#[test]
fn validate_protection_key_rejects_non_alphanumeric() {
    assert!(pro::validate_protection_key(b"Passw0rd"));
    assert!(pro::validate_protection_key(b"0123456789"));

    assert!(!pro::validate_protection_key(b""));
    assert!(!pro::validate_protection_key(b"has space"));
    assert!(!pro::validate_protection_key(b"punctuation!"));
    // Which is how Wolf 3.5's placeholder is caught.
    assert!(!pro::validate_protection_key(b"NOT POSSIBLE FOR WolfRPG v3.5"));
}

#[test]
fn unprotecting_a_project_is_an_xor_and_so_its_own_inverse() {
    for seed in 1..=2u32 {
        let plain = fill(256, seed);

        let mut data = plain.clone();
        unprotect::v35_project(&mut data);
        assert_ne!(data, plain, "seed {seed}");

        unprotect::v35_project(&mut data);
        assert_eq!(data, plain, "seed {seed}");

        // With a seed of its own, the same.
        unprotect::v1_project(&mut data, 77);
        assert_ne!(data, plain);
        unprotect::v1_project(&mut data, 77);
        assert_eq!(data, plain);
    }
}

#[test]
fn game_dat_update_size_rewrites_the_one_field_that_held_the_old_size() {
    // A synthetic Game.dat: the header's run of length-prefixed fields, then the size field.
    let mut game = pro::DEC_START.to_vec();
    let push_field = |game: &mut Vec<u8>, body: &[u8]| {
        game.extend_from_slice(&(body.len() as u32).to_le_bytes());
        game.extend_from_slice(body);
    };

    push_field(&mut game, &[1, 2, 3]);
    game.extend_from_slice(&9u32.to_le_bytes());
    push_field(&mut game, b"Title\0");
    push_field(&mut game, b"0000-0000\0");
    push_field(&mut game, &[0xAA, 0xBB]);
    push_field(&mut game, b"Font\0");

    let old_size = 500u32;
    game.extend_from_slice(&(old_size - 1).to_le_bytes());
    game.resize(game.len() + 32, 0);

    let before = game.clone();
    unprotect::game_dat_update_size(&mut game, old_size).expect("finding the size field");

    // Exactly one little-endian u32 changed, from the old size minus one to the length minus one.
    let new_size = game.len() as u32 - 1;
    let at = (0..=game.len() - 4)
        .find(|&at| before[at..at + 4] == (old_size - 1).to_le_bytes() && game[at..at + 4] == new_size.to_le_bytes())
        .expect("the size field now holds the new size");
    assert_eq!(before[..at], game[..at]);
    assert_eq!(before[at + 4..], game[at + 4..]);
}

#[test]
fn game_dat_update_size_gives_up_on_a_buffer_that_has_no_size_field() {
    let mut game = pro::DEC_START.to_vec();
    game.extend_from_slice(&0u32.to_le_bytes());
    game.resize(64, 0);

    assert!(unprotect::game_dat_update_size(&mut game, 12345).is_err());
}

#[test]
fn unprotect_v35_needs_the_protection_markers() {
    let mut data = fill(256, 1);
    assert_eq!(
        unprotect::v35_dat(&mut data, datadecrypt::v3_5::FileKind::GameDat).unwrap_err(),
        ProError::NotProtected
    );
}

#[test]
fn unprotect_v35_strips_and_restores_the_magic() {
    use datadecrypt::v3_5::FileKind;

    let mut data = fill(512, 0xAA);
    data[1] = 0x50;
    data[5] = 0x57;

    let out = unprotect::v35_dat(&mut data, FileKind::GameDat).expect("unprotecting");

    // The 143-byte Pro header is replaced by the file's own ten magic bytes.
    assert_eq!(&out[..10], FileKind::GameDat.magic());
    assert_eq!(out.len(), 512 - 143 + 10);
}

#[test]
fn dxarc_key_v2_and_key_buffer_and_v1_zero_len() {
    // V2 carrier: first byte != 0xA0 and != 0xF1
    let mut v2_carrier = fill(512, 7);
    v2_carrier[0] = 0x50;
    v2_carrier[7] = 0;
    v2_carrier[19] = 8;

    let key = pro::dxarc_key(&mut v2_carrier).unwrap();
    assert_eq!(key.version, pro::ProVersion::V2);
    assert_eq!(key.crypt_version, 1010);
    assert_eq!(key.key.len(), 8);
    assert!(key.pro_key.is_some());
    let buf = key.key_buffer();
    assert_eq!(buf.len(), 8 + 1 + 4);
    assert_eq!(buf[8], 0);
    assert_eq!(&buf[9..], &key.pro_key.unwrap());

    // V1 carrier with key_len == 0 -> KeyRecoveryFailed
    let mut v1_zero = fill(0x5CB8 + 32, 3);
    v1_zero[0] = 0xA0;
    v1_zero[19] = 0;
    assert_eq!(pro::dxarc_key(&mut v1_zero).unwrap_err(), ProError::KeyRecoveryFailed);
}

#[test]
fn protection_key_v2_recovers_tiled_key_and_rejects_invalid() {
    use fenriir::crypt::{aes, customrng::RngData, keystream::aes_key_gen};

    let mut plain = vec![0u8; 300];
    plain[0] = 1;
    plain[1] = 0x50;
    plain[5] = 0x55;
    plain[6] = 2;
    plain[8] = 3;

    let mut rd = RngData::new();
    let crypt = datadecrypt::v3_3::encrypt(&mut plain.clone(), &mut rd, datadecrypt::GAME_DAT_SEEDS).unwrap();

    let secret = b"ProKey99";
    for (i, slot) in plain[0xF..0xF + 128].iter_mut().enumerate() {
        *slot = ((i / secret.len()) as u8).wrapping_add(secret[i % secret.len()]);
    }
    let mut round_key = aes::round_key();
    aes_key_gen(&mut rd, crypt.key_bytes, &mut round_key);
    aes::ctr_xcrypt(&mut plain[0xF..0xF + 128], &mut round_key);
    datadecrypt::v3_3::encrypt(&mut plain, &mut rd, datadecrypt::GAME_DAT_SEEDS).unwrap();

    let (version, recovered) = pro::protection_key(&mut plain).unwrap();
    assert_eq!(version, pro::ProVersion::V2);
    assert_eq!(recovered, secret);

    // Random v2-shaped buffer without a valid tiled key -> KeyRecoveryFailed
    let mut bad_v2 = fill(300, 5);
    bad_v2[1] = 0x50;
    bad_v2[5] = 0x56;
    assert_eq!(
        pro::protection_key(&mut bad_v2).unwrap_err(),
        ProError::KeyRecoveryFailed
    );
}

#[test]
fn unprotect_v1_dat_game_dat_swaps_and_updates_size() {
    const KEY_LEN_OFFSET: usize = 0xF;
    const KEY_OFFSET: usize = 0x13;

    let key = b"TestKey1";
    let mut body = Vec::new();
    let push_field = |buf: &mut Vec<u8>, bytes: &[u8]| {
        buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(bytes);
    };
    push_field(&mut body, &[1, 2]);
    body.extend_from_slice(&9u32.to_le_bytes());
    push_field(&mut body, b"Title\0");
    push_field(&mut body, b"0000\0");
    push_field(&mut body, &[0xAA]);
    push_field(&mut body, b"Font\0");

    let old_size = (KEY_OFFSET + key.len() + body.len() + 4 + 16) as u32;
    body.extend_from_slice(&(old_size - 1).to_le_bytes());
    body.resize(body.len() + 16, 0);

    let mut plain = vec![0u8; KEY_OFFSET + key.len() + body.len()];
    plain[KEY_LEN_OFFSET..KEY_LEN_OFFSET + 4].copy_from_slice(&(key.len() as u32).to_le_bytes());
    plain[KEY_OFFSET..KEY_OFFSET + key.len()].copy_from_slice(key);
    plain[KEY_OFFSET + key.len()..].copy_from_slice(&body);

    let s0 = 0x12u8;
    let s8 = 0x34u8;
    let s6 = 0x56u8;
    let mut stream = vec![0u8; plain.len()];
    stream[0] = s0;
    stream[8] = s8;
    stream[6] = s6;
    datadecrypt::v2_0::decrypt(&mut stream, [s0, s8, s6]);

    let mut enc: Vec<u8> = plain.iter().zip(&stream).map(|(a, b)| a ^ b).collect();
    enc[0] = s0;
    enc[8] = s8;
    enc[6] = s6;

    let (out, project_seed) = unprotect::v1_dat(&mut enc, unprotect::Kind::GameDat).unwrap();
    assert_eq!(project_seed, i32::from(key[0] as i8) as u32);
    // Byte 6 and 9 were swapped from DEC_START
    assert_eq!(out[6], pro::DEC_START[9]);
    assert_eq!(out[9], pro::DEC_START[6]);
}

#[test]
fn sha512_multi_block_padding_wraparound() {
    use fenriir::crypt::sha512;

    // 111 bytes fits in one 128-byte block (111 + 1 + 16 = 128); 112 bytes wraps into a second block.
    let mut prev = sha512::hash(&[0x41u8; 111]);
    for len in [112usize, 127, 128, 129, 256] {
        let msg = vec![0x41u8; len];
        let h = sha512::hash(&msg);
        assert_ne!(h, prev, "len={len} collided with previous length");
        assert_eq!(sha512::digest(&h).len(), sha512::DIGEST_LEN);
        prev = h;
    }
    // Mutating the final byte of a 2-block message changes the digest.
    let mut msg = vec![0x5Au8; 140];
    let h1 = sha512::hash(&msg);
    msg[139] ^= 1;
    assert_ne!(h1, sha512::hash(&msg));
}

#[test]
fn unprotect_v1_dat_common_event_and_other() {
    let mut plain = vec![0x2Au8; 512];
    plain[0xF..0xF + 4].copy_from_slice(&4u32.to_le_bytes());
    plain[0x13..0x17].copy_from_slice(b"Key!");

    let mut enc = plain.clone();
    datadecrypt::v2_0::encrypt(&mut enc, [0x11, 0x22, 0x33]);
    enc[0] = 0x11;
    enc[3] = 0x22;
    enc[9] = 0x33;

    for kind in [unprotect::Kind::CommonEvent, unprotect::Kind::Other] {
        let mut copy = enc.clone();
        let (out, seed) = unprotect::v1_dat(&mut copy, kind).unwrap();
        assert_eq!(seed, i32::from(b'K' as i8) as u32);
        let mut want_head = pro::DEC_START;
        if kind == unprotect::Kind::CommonEvent {
            want_head[8] = 0x43;
        }
        assert_eq!(&out[..want_head.len()], &want_head);
        assert_eq!(&out[want_head.len()..], &plain[0x17..]);
    }
}
