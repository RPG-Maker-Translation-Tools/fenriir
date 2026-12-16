//! DXA archives. The input is read as an archive, trying the fixtures' keys and every known one, and is also packed
//! into a new archive that must read back unchanged.

use fenriir::dxa::{Archive, builder::Builder, detect, header::Generation};

/// Keys of the fixtures and seeds.
const KEYS: [&[u8]; 3] = [b"fenriir-v5-test-key", b"fenriir-v6-test-key", b"fenriir-v8-test-key"];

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

    // The first half names the file, the second is its content.
    let (path, content) = data.split_at(data.len() / 2);
    let mut builder = Builder::new(generation).key(key);
    // Bad paths are refused.
    if builder.insert(&path[..path.len().min(64)], content.to_vec()).is_err() {
        return;
    }
    let packed = builder.finish().expect("an inserted tree packs");

    let (archive, _) = detect::open(&packed, &KEYS).expect("own archive opens");
    let [entry] = archive.entries() else {
        panic!("one file went in, {} came out", archive.entries().len());
    };
    assert!(archive.read_raw(entry).expect("own entry reads") == content);
}
