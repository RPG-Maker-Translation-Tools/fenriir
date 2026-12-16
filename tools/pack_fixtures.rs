use fenriir::dxa::{
    builder::{Builder, Options},
    header::Generation,
};

/// The C++ harness's filler, so the two sides build recognisably similar trees.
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
