//! The data-file encode side: every cipher's `encrypt` must be the exact inverse of its `decrypt`,
//! so a file that was decoded can be put back as it was. `encrypt(decrypt(x)) == x` is the whole
//! requirement, and nothing outside Wolf has an `encrypt` to compare against.

use fenriir::crypt::{customrng::RngData, datadecrypt};

/// A deterministic filler: `len` bytes of a small LCG started at `seed`.
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn fill(len: usize, seed: u32) -> Vec<u8> {
    let mut s = seed;
    (0..len)
        .map(|_| {
            s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (s >> 16) as u8
        })
        .collect()
}

/// Report the first differing offset rather than dumping two buffers.
fn assert_same(what: &str, want: &[u8], got: &[u8]) {
    if want == got {
        return;
    }

    assert_eq!(want.len(), got.len(), "{what}: length");

    let at = want.iter().zip(got).position(|(a, b)| a != b).unwrap();
    let lo = at.saturating_sub(8);
    let hi = (at + 8).min(want.len());
    panic!(
        "{what}: first differs at {at}\n  want {:02x?}\n  got  {:02x?}",
        &want[lo..hi],
        &got[lo..hi]
    );
}

// --------------------------------------------------------------- v2.0

#[test]
fn v2_0_encrypt_is_the_inverse() {
    const SEEDS: [[u8; 3]; 3] = [[1, 2, 3], [0x11, 0x22, 0x33], [0, 0, 0]];

    let want = fill(512, 0x88);
    for seeds in SEEDS {
        let mut data = want.clone();
        datadecrypt::v2_0::decrypt(&mut data, seeds);
        assert_ne!(data, want, "v2_0 seeds {seeds:?}: decrypting changes something");

        datadecrypt::v2_0::encrypt(&mut data, seeds);
        assert_same(&format!("v2_0 seeds {seeds:?}"), &want, &data);
    }
}

// --------------------------------------------------------------- v3.3

#[test]
fn v3_3_encrypt_is_the_inverse() {
    const LEN: usize = 2048;

    let mut rd = Box::new(RngData::new());
    for seed in 1..=2u32 {
        let want = fill(LEN, seed);

        let mut data = want.clone();
        let decrypted = datadecrypt::v3_3::decrypt(&mut data, &mut rd, datadecrypt::DEFAULT_SEEDS).unwrap();
        assert_ne!(data, want, "seed {seed}: decrypting changes something");

        // Encrypting recovers the parameters decrypting used - which is what lets a decoded file be
        // put back - as well as the bytes.
        let encrypted = datadecrypt::v3_3::encrypt(&mut data, &mut rd, datadecrypt::DEFAULT_SEEDS).unwrap();
        assert_eq!(encrypted.data_size, decrypted.data_size, "seed {seed} data_size");
        assert_eq!(encrypted.key_bytes, decrypted.key_bytes, "seed {seed} key_bytes");
        assert_eq!(encrypted.seed_bytes, decrypted.seed_bytes, "seed {seed} seed_bytes");

        assert_same(&format!("v3_3 seed {seed}"), &want, &data);
    }
}

// --------------------------------------------------------------- v3.5

#[test]
fn v3_5_encrypt_is_the_inverse() {
    use datadecrypt::v3_5::FileKind;
    const KINDS: [FileKind; 4] = [
        FileKind::GameDat,
        FileKind::DataBase,
        FileKind::CommonEvent,
        FileKind::TileSetData,
    ];
    const LEN: usize = 512;

    for kind in KINDS {
        let mut want = fill(LEN, 0xAA);
        want[1] = 0x50;
        want[5] = 0x57;

        let mut data = want.clone();
        datadecrypt::v3_5::decrypt(&mut data, kind).unwrap();
        assert_ne!(data, want, "v3_5 {kind:?}: decrypting changes bytes");
        datadecrypt::v3_5::encrypt(&mut data, kind).unwrap();

        assert_same(&format!("v3_5 {kind:?}"), &want, &data);
    }
}

// --------------------------------------------------------------- lz4

#[test]
fn lz4_matches_reference() {
    // Same record layout as the DXA codec fixtures: u32 rawLen, u32 pressedLen, raw, pressed.
    let fixture = include_bytes!("../fixtures/lz4.bin");

    let mut at = 0;
    let mut records = 0;
    while at < fixture.len() {
        let raw_len = u32::from_le_bytes(fixture[at..at + 4].try_into().unwrap()) as usize;
        let pressed_len = u32::from_le_bytes(fixture[at + 4..at + 8].try_into().unwrap()) as usize;
        let raw = &fixture[at + 8..at + 8 + raw_len];
        let pressed = &fixture[at + 8 + raw_len..at + 8 + raw_len + pressed_len];
        at += 8 + raw_len + pressed_len;
        records += 1;

        let got = fenriir::rpg::lz4::compress(raw);

        if cfg!(feature = "lz4-exact") {
            assert_same(&format!("lz4 record {records} ({raw_len} bytes)"), pressed, &got);
        }

        // Whichever compressor produced it, the block must be valid LZ4.
        let mut back = vec![0u8; raw_len];
        lz4_flex::block::decompress_into(&got, &mut back).unwrap();
        assert_same(&format!("lz4 round-trip {records}"), raw, &back);
    }

    assert!(records > 0, "the lz4 fixture is empty");
}
