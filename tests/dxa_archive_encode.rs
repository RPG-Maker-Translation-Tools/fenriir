//! Whole-archive re-packing, held to the same bar as the codecs: **byte-identical to DxLib**.
//!
//! `fixtures/dxa_v6.bin` and `fixtures/dxa_v8.bin` are archives DxLib itself built from a tree the
//! harness chose to hit the awkward paths - an empty file, an incompressible one, an 80 KB one
//! that triggers the split-Huffman layout, mixed-case names that change the v8 per-file key, and a
//! `game.dat` carrying Wolf's anti-extraction notice.
//!
//! v5 has no encoder fixture: `DXArchive_VER5::EncodeArchive` crashes in a 64-bit Unicode build
//! (see `tools/dxlib-vectors/dxa_vectors.cpp`), so nothing known-good exists to compare with.

use fenriir::dxa::Archive;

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

// ---------------------------------------------------------------- archives

/// Open an archive, rebuild it untouched, and demand the same bytes back.
fn rebuilds_identically(what: &str, bytes: &[u8], key: &[u8]) {
    let archive = Archive::open(bytes, key).expect("opening");
    let got = archive.rebuild().expect("rebuilding").finish().expect("finishing");
    assert_same(what, bytes, &got);
}

#[test]
fn dxa_v8_rebuilds_byte_identically() {
    let bytes = include_bytes!("../fixtures/dxa_v8.bin");
    rebuilds_identically("dxa_v8", bytes, b"fenriir-v8-test-key\0");
}

#[test]
fn dxa_v6_rebuilds_byte_identically() {
    let bytes = include_bytes!("../fixtures/dxa_v6.bin");
    rebuilds_identically("dxa_v6", bytes, b"fenriir-v6-test-key\0");
}

/// An archive with an *edited* entry cannot be byte-identical, but must read back correctly.
#[test]
fn an_edited_entry_survives_a_repack() {
    let bytes = include_bytes!("../fixtures/dxa_v8.bin");
    let key: &[u8] = b"fenriir-v8-test-key\0";

    let archive = Archive::open(bytes, key).expect("opening");
    let mut builder = archive.rebuild().expect("rebuilding");

    let edited = b"replaced by the test".to_vec();
    assert!(builder.replace(b"a.txt", edited.clone()), "a.txt is not in the archive");

    let packed = builder.finish().expect("finishing");

    let again = Archive::open(&packed, key).expect("re-opening");
    let mut found = false;
    for entry in again.entries() {
        let want = if entry.path.eq_ignore_ascii_case(b"a.txt") {
            found = true;
            edited.clone()
        } else {
            archive
                .entries()
                .iter()
                .find(|e| e.path == entry.path)
                .map(|e| archive.read(e).unwrap())
                .expect("entry vanished from the repack")
        };

        assert_same(
            &String::from_utf8_lossy(&entry.path),
            &want,
            &again.read(entry).unwrap(),
        );
    }
    assert!(found, "the edited entry is not in the repack");
}

// ------------------------------------------------------ building from scratch

mod from_scratch {
    use super::assert_same;
    use fenriir::dxa::{
        Archive,
        builder::{Builder, Options},
        header::Generation,
    };

    /// The same mix of shapes the C++ harness builds its trees from.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
    )]
    fn tree() -> Vec<(&'static [u8], Vec<u8>)> {
        let repetitive = |len: usize| -> Vec<u8> {
            let pattern = b"WOLF RPG Editor data block; ";
            (0..len).map(|i| pattern[i % pattern.len()]).collect()
        };
        let fill = |len: usize, seed: u32| -> Vec<u8> {
            let mut s = seed;
            (0..len)
                .map(|_| {
                    s = s.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (s >> 16) as u8
                })
                .collect()
        };

        vec![
            (b"a.txt".as_slice(), repetitive(37)),
            (b"MixedCase.Dat".as_slice(), fill(1500, 0x101)),
            (b"incompressible.bin".as_slice(), fill(4096, 0xC0DE)),
            (b"repeat.bin".as_slice(), repetitive(30_000)),
            (b"empty.bin".as_slice(), Vec::new()),
            // Long enough to exercise the split-Huffman path.
            (b"big.bin".as_slice(), repetitive(80_000)),
            (b"sub/nested.txt".as_slice(), repetitive(500)),
            (b"sub/deep/deep.bin".as_slice(), fill(2000, 0x202)),
        ]
    }

    fn round_trip(generation: Generation, options: Options, key: &[u8]) {
        let files = tree();

        let mut builder = Builder::new(generation).key(key).options(options);
        for (path, data) in &files {
            builder.insert(path, data.clone()).expect("inserting");
        }

        let packed = builder.finish().expect("packing");
        let archive = Archive::open(&packed, key).expect("re-opening");

        assert_eq!(archive.entries().len(), files.len(), "{generation:?}: entry count");
        assert_eq!(archive.generation(), generation, "{generation:?}: generation");

        for (path, want) in &files {
            let entry = archive
                .entries()
                .iter()
                .find(|e| e.path == *path)
                .unwrap_or_else(|| panic!("{generation:?}: {} is missing", String::from_utf8_lossy(path)));

            assert_same(
                &format!("{generation:?} {}", String::from_utf8_lossy(path)),
                want,
                &archive.read(entry).expect("reading"),
            );
        }

        // And packing the re-opened archive again must be a fixed point.
        let again = archive.rebuild().expect("rebuilding").finish().expect("finishing");
        assert_same(&format!("{generation:?} repack"), &packed, &again);
    }

    /// v5 has no byte-exact reference: DxLib's own `DXArchive_VER5::EncodeArchive` crashes in a
    /// 64-bit Unicode build, so nothing known-good exists to compare against. This checks the two
    /// weaker properties that are available - it decodes back, and it repacks to itself.
    #[test]
    fn v5_round_trips() {
        round_trip(Generation::V5, Options::wolf(), b"fenriir-v5-test-key\0");
    }

    #[test]
    fn v6_round_trips() {
        round_trip(Generation::V6, Options::wolf(), b"fenriir-v6-test-key\0");
    }

    #[test]
    fn v8_round_trips() {
        round_trip(Generation::V8, Options::wolf(), b"fenriir-v8-test-key\0");
    }

    #[test]
    fn the_options_all_work() {
        let variants = [
            Options {
                press: false,
                ..Options::wolf()
            },
            Options {
                huffman_encode_kb: 0,
                ..Options::wolf()
            },
            Options {
                huffman_encode_kb: 0xFF,
                ..Options::wolf()
            },
            Options {
                always_huffman: false,
                ..Options::wolf()
            },
            Options {
                max_press: true,
                ..Options::wolf()
            },
            Options {
                no_key: true,
                ..Options::wolf()
            },
        ];

        for options in variants {
            round_trip(Generation::V8, options, b"fenriir-v8-test-key\0");
        }
    }
}

// ------------------------------------------ archives DxLib checked for us

/// The other direction of verification: `fixtures/pack_v{5,6,8}.bin` are archives *this crate*
/// packed, and the manifests beside them are what DxLib's own `DecodeArchive` got out of them.
///
/// For v5 this is the only verification there is - DxLib cannot encode a v5 archive in a 64-bit
/// Unicode build, so there is no reference to compare bytes against, only DxLib's willingness to
/// read what we wrote.
mod dxlib_verified {
    use super::assert_same;
    use fenriir::dxa::Archive;
    use std::collections::BTreeMap;

    /// `<size> <sha256> <path>` per line, `#` comments allowed.
    fn manifest(text: &str) -> BTreeMap<String, (u64, String)> {
        text.lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
            .map(|line| {
                let mut parts = line.splitn(3, ' ');
                let size = parts.next().unwrap().parse().unwrap();
                let hash = parts.next().unwrap().to_owned();
                let path = parts.next().unwrap().to_owned();
                (path, (size, hash))
            })
            .collect()
    }

    fn hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
            .iter()
            .fold(String::with_capacity(64), |mut out, b| {
                use std::fmt::Write as _;
                write!(out, "{b:02x}").unwrap();
                out
            })
    }

    fn check(name: &str, packed: &[u8], manifest_text: &str, key: &[u8]) {
        let want = manifest(manifest_text);
        let archive = Archive::open(packed, key).expect("opening");

        assert_eq!(archive.entries().len(), want.len(), "{name}: entry count");

        for entry in archive.entries() {
            let path = String::from_utf8_lossy(&entry.path).into_owned();
            let (size, hash) = want
                .get(&path)
                .unwrap_or_else(|| panic!("{name}: DxLib did not extract {path}"));

            let data = archive.read(entry).expect("reading");
            assert_eq!(data.len() as u64, *size, "{name}: {path} size");
            assert_eq!(&hex(&data), hash, "{name}: {path} contents");
        }

        // And the packer is still producing exactly the bytes DxLib was shown.
        let again = archive.rebuild().expect("rebuilding").finish().expect("finishing");
        assert_same(&format!("{name} repack"), packed, &again);
    }

    #[test]
    fn v5_is_what_dxlib_read() {
        check(
            "pack_v5",
            include_bytes!("../fixtures/pack_v5.bin"),
            include_str!("../fixtures/pack_v5_manifest.txt"),
            b"fenriir-v5-test-key\0",
        );
    }

    #[test]
    fn v6_is_what_dxlib_read() {
        check(
            "pack_v6",
            include_bytes!("../fixtures/pack_v6.bin"),
            include_str!("../fixtures/pack_v6_manifest.txt"),
            b"fenriir-v6-test-key\0",
        );
    }

    #[test]
    fn v8_is_what_dxlib_read() {
        check(
            "pack_v8",
            include_bytes!("../fixtures/pack_v8.bin"),
            include_str!("../fixtures/pack_v8_manifest.txt"),
            b"fenriir-v8-test-key\0",
        );
    }
}

#[test]
fn a_name_with_a_nul_is_refused() {
    use fenriir::dxa::{builder::Builder, header::Generation};

    let mut builder = Builder::new(Generation::V8).key(b"key");

    assert!(builder.insert(b"a\0b", b"data".to_vec()).is_err());
    assert!(builder.insert(b"dir\0/file", b"data".to_vec()).is_err());
}
