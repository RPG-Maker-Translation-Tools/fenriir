//! The DXA encode side, held to the strongest bar available: **byte-identical to DxLib**.
//!
//! `fixtures/dxa_lzss.bin` and `fixtures/dxa_huffman.bin` are not just decoder inputs - they are
//! DxLib's own *encoder* output for two known buffers, so a port can be compared against them
//! directly. `fixtures/dxa_v6.bin` and `fixtures/dxa_v8.bin` are whole archives DxLib built from a
//! tree the harness chose to hit the awkward paths: an empty file, an incompressible one, an 80 KB
//! one that triggers the split-Huffman layout, mixed-case names that change the v8 per-file key,
//! and a `game.dat` carrying Wolf's anti-extraction notice.
//!
//! v5 has no encoder fixture: `DXArchive_VER5::EncodeArchive` crashes in a 64-bit Unicode build
//! (see `tools/dxlib-vectors/dxa_vectors.cpp`), so nothing known-good exists to compare with.
//! Its test is correspondingly weaker and says so.

use fenriir::{
    dxa::{huffman, lzss},
    error::DxaError,
};

/// Split a codec fixture into `(raw, pressed)` pairs.
///
/// Record layout: `u32 rawLen, u32 pressedLen, raw bytes, pressed bytes`.
fn codec_records(bytes: &[u8]) -> Vec<(&[u8], &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;

    while at < bytes.len() {
        let raw_len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let pressed_len = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        at += 8;

        out.push((
            &bytes[at..at + raw_len],
            &bytes[at + raw_len..at + raw_len + pressed_len],
        ));
        at += raw_len + pressed_len;
    }

    assert_eq!(at, bytes.len(), "codec fixture did not divide into whole records");
    out
}

/// Say where two buffers first differ, so a failure names an offset rather than a length.
fn assert_same(what: &str, want: &[u8], got: &[u8]) {
    if want == got {
        return;
    }

    assert!(
        want.len() == got.len(),
        "{what}: length, want {} got {}",
        want.len(),
        got.len()
    );

    let at = want.iter().zip(got).position(|(a, b)| a != b).unwrap();
    let lo = at.saturating_sub(8);
    let hi = (at + 8).min(want.len());
    panic!(
        "{what}: first differs at {at}\n  want {:02x?}\n  got  {:02x?}",
        &want[lo..hi],
        &got[lo..hi]
    );
}

// ------------------------------------------------------------------ codecs

#[test]
fn lzss_encodes_exactly_as_dxlib_does() {
    let records = codec_records(include_bytes!("../fixtures/dxa_lzss.bin"));
    assert_eq!(records.len(), 2);

    for (case, (raw, pressed)) in records.iter().enumerate() {
        let got = lzss::encode(raw, false);
        assert_same(&format!("lzss case {case} ({} bytes)", raw.len()), pressed, &got);
    }
}

#[test]
fn lzss_round_trips_through_its_own_decoder() {
    // Covers the shapes the fixture does not: empty, tiny, and a long single run.
    let samples: [Vec<u8>; 4] = [
        Vec::new(),
        b"WOLF".to_vec(),
        vec![0x5A; 70_000],
        (0..5000u32).map(|i| (i % 7) as u8).collect(),
    ];

    for (case, raw) in samples.iter().enumerate() {
        for max_press in [false, true] {
            let pressed = lzss::encode(raw, max_press);
            assert_eq!(lzss::decoded_size(&pressed).unwrap(), raw.len(), "case {case} size");
            assert_same(
                &format!("lzss round-trip {case} max_press={max_press}"),
                raw,
                &lzss::decode(&pressed).unwrap(),
            );
        }
    }
}

#[test]
fn huffman_encodes_exactly_as_dxlib_does() {
    let records = codec_records(include_bytes!("../fixtures/dxa_huffman.bin"));
    assert_eq!(records.len(), 2);

    for (case, (raw, pressed)) in records.iter().enumerate() {
        let got = huffman::encode(raw);
        assert_same(&format!("huffman case {case} ({} bytes)", raw.len()), pressed, &got);
    }
}

#[test]
fn huffman_round_trips_through_its_own_decoder() {
    let samples: [Vec<u8>; 4] = [
        Vec::new(),
        b"WOLF".to_vec(),
        vec![0x5A; 70_000],
        (0..5000u32).map(|i| (i % 7) as u8).collect(),
    ];

    for (case, raw) in samples.iter().enumerate() {
        let pressed = huffman::encode(raw);
        assert_same(
            &format!("huffman round-trip {case}"),
            raw,
            &huffman::decode(&pressed).unwrap(),
        );
    }
}

#[test]
fn lzss_decode_rejects_corrupt_and_truncated_streams() {
    let hdr = |dest: u32, src: u32, keycode: u8| -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&dest.to_le_bytes());
        v.extend_from_slice(&src.to_le_bytes());
        v.push(keycode);
        v
    };

    // Output overrun on literal
    let mut s = hdr(1, 11, 0xAA);
    s.extend_from_slice(&[1, 2]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));

    // Output overrun on escaped keycode
    let mut s = hdr(1, 12, 0xAA);
    s.extend_from_slice(&[1, 0xAA, 0xAA]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));

    // Truncated mid-escape
    let mut s = hdr(2, 11, 0xAA);
    s.extend_from_slice(&[0xAA]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Truncated { .. })));

    // Invalid back-reference width (code & 3 == 3)
    let mut s = hdr(4, 12, 0xAA);
    s.extend_from_slice(&[0xAA, 0x03, 0x00]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));

    // Back-reference before start of output
    let mut s = hdr(4, 12, 0xAA);
    s.extend_from_slice(&[0xAA, 0x00, 0x05]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));

    // Output overrun on match (1 literal + match of run 4 when dest=2)
    let mut s = hdr(2, 13, 0xAA);
    s.extend_from_slice(&[1, 0xAA, 0x00, 0x00]);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));

    // Wrong decoded length (dest=4, only 1 literal emitted)
    let mut s = hdr(4, 10, 0xAA);
    s.push(1);
    assert!(matches!(lzss::decode(&s), Err(DxaError::Corrupt { .. })));
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn lzss_encode_large_buffer_exercises_unlink_and_3byte_distance() {
    let len = 3 * 1024 * 1024 + 64;
    let mut raw: Vec<u8> = (0..len)
        .map(|i| ((i as u32).wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    // 40-byte pattern at 0 repeated at 70_000 (> 64 KiB => 3-byte distance)
    let pattern: Vec<u8> = (0..40u8).map(|i| i.wrapping_mul(7)).collect();
    raw[..40].copy_from_slice(&pattern);
    raw[70_000..70_040].copy_from_slice(&pattern);
    // Ensure trailing bytes contain every byte value so keycode is hit at tail
    for b in 0..=255u8 {
        raw[len - 256 + usize::from(b)] = b;
    }

    let pressed = lzss::encode(&raw, false);
    assert_eq!(lzss::decode(&pressed).unwrap(), raw);
}

#[test]
fn huffman_decode_rejects_corrupt_prefix_and_tree_walk() {
    // Valid encoded stream, then truncate body to empty
    let encoded = huffman::encode(b"hello world, this is a huffman test!");
    assert!(matches!(
        huffman::decode(&encoded[..encoded.len() - 1]),
        Err(DxaError::Truncated { .. } | DxaError::Corrupt { .. })
    ));

    // Truncate body so declared original_size exceeds body.len() * 8 (Corrupt)
    let mut sample = Vec::new();
    for i in 0..300u32 {
        sample.push((i % 200) as u8);
    }
    let huff = huffman::encode(&sample);
    let oversized = &huff[..huff.len() - 250];
    assert!(matches!(huffman::decode(oversized), Err(DxaError::Corrupt { .. })));

    // Truncate body just enough that original_size <= body.len() * 8 passes,
    // but the 8-bit codes still exhaust the body mid-decode (Truncated).
    let mid_trunc = &huff[..huff.len() - 10];
    assert!(matches!(huffman::decode(mid_trunc), Err(DxaError::Truncated { .. })));
}
