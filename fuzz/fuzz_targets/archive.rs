//! DXA archives. The input is read as an archive, trying the fixtures' keys and every known one, and is also packed
//! into a new archive that must read back unchanged.

use fenriir::{
    dxa::{
        Archive,
        builder::{Builder, Options},
        detect,
        header::Generation,
    },
    error::DxaError,
};

/// Keys of the fixtures and seeds.
/// The last one is three times the v8 key: a ChaCha20 Pro archive (crypt version `0xC8`) carries its nonce in the key too.
const KEYS: [&[u8]; 4] = [
    b"fenriir-v5-test-key",
    b"fenriir-v6-test-key",
    b"fenriir-v8-test-key",
    b"fenriir-v8-test-keyfenriir-v8-test-keyfenriir-v8-test-key",
];

/// Bounds the work a single input can cost; the library's own limits are what's under test.
const MAX_SIZE: u64 = 1 << 22;
/// Bounds total decompressed bytes across all entries in a single archive.
const MAX_TOTAL: u64 = 8 << 20;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        read(data);
        pack(data);
    });
}

fn read(data: &[u8]) {
    let Ok((archive, _)) = detect::open(data, &KEYS) else {
        return;
    };
    let mut small = true;
    let mut total_size = 0u64;
    for entry in archive.entries() {
        total_size = total_size.saturating_add(entry.size);
        small &= entry.size <= MAX_SIZE && total_size <= MAX_TOTAL;
    }
    let mut read_total = 0u64;
    for entry in archive
        .entries()
        .iter()
        .take(256)
        .filter(|entry| entry.size <= MAX_SIZE)
    {
        if read_total.saturating_add(entry.size) > MAX_TOTAL {
            break;
        }
        read_total = read_total.saturating_add(entry.size);
        let _ = archive.read(entry);
        let _ = archive.read_raw(entry);
    }

    if small
        && archive.entries().len() <= 256
        && let Ok(packed) = archive.rebuild().and_then(Builder::finish)
    {
        // A repacked archive holds the same files with the same contents.
        // Compared as sorted lists, since a corrupt archive can hold one path twice.
        let (rebuilt, _) = detect::open(&packed, &KEYS).expect("a rebuilt archive opens");
        assert!(
            files(&rebuilt) == files(&archive),
            "rebuild keeps every file and its contents"
        );
    }
}

fn files<'a>(archive: &'a Archive<'_>) -> Vec<(&'a [u8], Option<Vec<u8>>)> {
    let mut files: Vec<_> = archive
        .entries()
        .iter()
        .map(|entry| (&entry.path[..], archive.read(entry).ok()))
        .collect();
    files.sort_unstable();
    files
}

fn pack(data: &[u8]) {
    let options = data.last().copied().unwrap_or(0);
    let (generation, key) = [
        (Generation::V5, KEYS[0]),
        (Generation::V6, KEYS[1]),
        (Generation::V8, KEYS[2]),
    ][usize::from(options % 3)];

    // Only v8 takes a crypt version: none, ChaCha20, and each of Wolf's own layers.
    let pick = data.iter().rev().nth(1).copied().unwrap_or(0);
    let crypt_version = if generation == Generation::V8 {
        [0, 0x64, 0xC8, 0x12C, 0x14B, 0x15E, 1000, 1010, 1020][usize::from(pick % 9)]
    } else {
        0
    };
    // A ChaCha20 Pro key holds its nonce too.
    let long_key = [key, key, key].concat();
    let key = if crypt_version == 0xC8 { &long_key[..] } else { key };
    let flags = data.iter().rev().nth(2).copied().unwrap_or(0);
    let options = Options {
        press: flags & 1 != 0,
        max_press: flags & 2 != 0,
        always_huffman: flags & 4 != 0,
        huffman_encode_kb: [0, 1, 12, 0xFF][usize::from(flags >> 3) % 4],
        no_key: flags & 32 != 0,
    };

    // The first half names the file, the second is its content.
    let (path, content) = data.split_at(data.len() / 2);
    let mut builder = Builder::new(generation)
        .key(key)
        .crypt_version(crypt_version)
        .options(options);
    // Bad paths are refused.
    if builder.insert(&path[..path.len().min(64)], content.to_vec()).is_err() {
        return;
    }
    let packed = match builder.finish() {
        Ok(packed) => packed,
        // Wolf's own layer covers a minimum of 1 KiB.
        Err(DxaError::Truncated { .. }) => return,
        Err(err) => panic!("an inserted tree packs: {err}"),
    };

    let archive = Archive::open(&packed, key).expect("own archive opens");
    let [entry] = archive.entries() else {
        panic!("one file went in, {} came out", archive.entries().len());
    };
    assert!(archive.read_raw(entry).expect("own entry reads") == content);
}
