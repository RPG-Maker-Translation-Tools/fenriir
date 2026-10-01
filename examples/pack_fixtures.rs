//! Writes the archives this crate's *packer* produces, for DxLib to check.
//!
//! `tools/dxlib-vectors/` goes the other way: DxLib encodes, this crate decodes. That leaves
//! one direction unverified - archives this crate encodes - and for DXA v5 it is the only
//! verification available at all, because `DXArchive_VER5::EncodeArchive` crashes in a 64-bit
//! Unicode build and so cannot produce a reference archive to compare against.
//!
//! So: this writes `fixtures/pack_v{5,6,8}.bin`, and `tools/dxlib-vectors/verify_pack.cpp`
//! extracts each one with DxLib's own `DecodeArchive` and writes the manifest beside it.
//! `tests/dxa_archive_encode.rs` then holds both ends - that the packer still produces those exact
//! bytes, and that this crate reads back what DxLib says is in them.
//!
//! Run from the repo root:
//!
//! ```text
//! cargo run --release --example pack_fixtures
//! lua tools/dxlib-vectors/build.lua <UberWolf checkout>   # regenerates the manifests
//! ```

use fenriir::dxa::{
    builder::{Builder, Options},
    header::Generation,
};

/// The C++ harness's filler, so the two sides build recognisably similar trees.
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

fn repetitive(len: usize) -> Vec<u8> {
    let pattern = b"WOLF RPG Editor data block; ";
    (0..len).map(|i| pattern[i % pattern.len()]).collect()
}

/// Mixed sizes and compressibility, nested directories, and mixed-case names - which matter,
/// because v8 derives a per-file key from the uppercased name and its parents'.
fn tree() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("a.txt", repetitive(37)),
        ("MixedCase.Dat", fill(1500, 0x101)),
        ("incompressible.bin", fill(4096, 0xC0DE)),
        ("repeat.bin", repetitive(30_000)),
        ("empty.bin", Vec::new()),
        // Long enough to exercise the split-Huffman path, whose two ends are coded and whose
        // middle is stored raw.
        ("big.bin", repetitive(80_000)),
        ("sub/nested.txt", repetitive(500)),
        ("sub/deep/deep.bin", fill(2000, 0x202)),
    ]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let targets = [
        ("pack_v5", Generation::V5, "fenriir-v5-test-key"),
        ("pack_v6", Generation::V6, "fenriir-v6-test-key"),
        ("pack_v8", Generation::V8, "fenriir-v8-test-key"),
    ];

    for (name, generation, key) in targets {
        let mut key_bytes = key.as_bytes().to_vec();
        key_bytes.push(0);

        let mut builder = Builder::new(generation).key(&key_bytes).options(Options::wolf());
        for (path, data) in tree() {
            builder.insert(path.as_bytes(), data).expect("inserting");
        }

        let packed = builder.finish()?;
        let path = format!("fixtures/{name}.bin");
        std::fs::write(&path, &packed)?;

        println!(
            "{path}: {} bytes, {generation:?}, key {key:?} ({} hex)",
            packed.len(),
            key_bytes
                .iter()
                .fold(String::with_capacity(key_bytes.len() * 2), |mut out, b| {
                    use std::fmt::Write as _;
                    write!(out, "{b:02X}").unwrap();
                    out
                })
        );
    }

    Ok(())
}
