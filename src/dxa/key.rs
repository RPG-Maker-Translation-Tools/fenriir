//! Apply DXA's XOR encryption. Derive the key with [`create_v5`] for versions 1-6 or
//! [`create_v8`] for 7-8. Call [`apply`] again at the same stream position to undo it.
//! [`Archive::read`](super::Archive::read) handles positions for you.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::dxa::key;
//!
//! let key = key::create_v8(b"demo");
//! let mut data = *b"example";
//! key::apply(&mut data, &key, 0);
//! key::apply(&mut data, &key, 0);
//! assert_eq!(&data, b"example");
//! ```

/// Keystream length for DXA v7 and v8.
pub const KEY_BYTES_V8: usize = 7;
/// Keystream length for DXA v1 through v6.
pub const KEY_BYTES_V5: usize = 12;

/// Longest key string DxLib reads. Anything past this is ignored.
pub const KEY_STRING_MAX: usize = 63;

/// The key string DxLib substitutes when none is given.
///
/// The comment in the C++ says `"DXLIBARC"`; the bytes say otherwise.
pub const DEFAULT_KEY_STRING: &[u8; 8] = b"DXBDXARC";

/// CRC-32 (reflected, polynomial `0xEDB88320`), as DxLib computes it.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    crc32_of(data.iter().copied())
}

/// CRC-32 over any byte sequence.
///
/// Taking an iterator rather than a slice is what lets [`create_v8`] hash the even and odd bytes
/// of a key string without materialising either half.
pub fn crc32_of<I: IntoIterator<Item = u8>>(bytes: I) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;

    for byte in bytes {
        let mut acc = (crc ^ u32::from(byte)) & 0xFF;
        for _ in 0..8 {
            acc = if acc & 1 != 0 {
                (acc >> 1) ^ 0xEDB8_8320
            } else {
                acc >> 1
            };
        }
        crc = acc ^ (crc >> 8);
    }

    crc ^ 0xFFFF_FFFF
}

/// Derive the 7-byte v8 keystream from a key string.
///
/// A key string shorter than four bytes is padded with [`DEFAULT_KEY_STRING`] first - and, as in
/// the C++, that padding is a *string* copy, so it stops at the first NUL in `source`.
#[must_use]
pub fn create_v8(source: &[u8]) -> [u8; KEY_BYTES_V8] {
    let mut padded = [0u8; 4 + DEFAULT_KEY_STRING.len()];
    let source = if source.len() < 4 {
        // The C++ strcpy's `source` then appends the default; a NUL inside `source` truncates it.
        let head = source.iter().position(|b| *b == 0).unwrap_or(source.len());
        padded[..head].copy_from_slice(&source[..head]);
        padded[head..head + DEFAULT_KEY_STRING.len()].copy_from_slice(DEFAULT_KEY_STRING);
        &padded[..head + DEFAULT_KEY_STRING.len()]
    } else {
        source
    };

    let crc0 = crc32_of(source.iter().step_by(2).copied());
    let crc1 = crc32_of(source.iter().skip(1).step_by(2).copied());

    let mut key = [0u8; KEY_BYTES_V8];
    key[..4].copy_from_slice(&crc0.to_le_bytes());
    key[4..].copy_from_slice(&crc1.to_le_bytes()[..3]);
    key
}

/// Derive the 12-byte v1-v6 keystream from a key string.
///
/// An **empty** `source` returns the tiling buffer untouched rather than looping forever, which is
/// what `DXArchive_VER5::KeyCreate` does: its `for (i = 0; i + Len <= 12; i += Len)` never
/// advances when `Len` is zero. No real archive uses an empty key, so the difference is
/// unobservable in practice - but hanging is not an option.
#[must_use]
pub fn create_v5(source: &[u8]) -> [u8; KEY_BYTES_V5] {
    // A NULL key string fills with 0xAA; the C++ reaches that branch only for NULL, and an
    // empty slice is the closest thing this API has to it.
    let mut key = [0xAAu8; KEY_BYTES_V5];

    // DxLib measures the key with strlen, so a NUL cuts it short.
    let len = source.iter().position(|b| *b == 0).unwrap_or(source.len());

    if len > KEY_BYTES_V5 {
        key.copy_from_slice(&source[..KEY_BYTES_V5]);
    } else if len > 0 {
        for chunk in key.chunks_mut(len) {
            let take = chunk.len().min(len);
            chunk[..take].copy_from_slice(&source[..take]);
        }
    }

    key[0] = !key[0];
    key[1] = key[1].rotate_right(4);
    key[2] ^= 0x8A;
    key[3] = !key[3].rotate_right(4);
    key[4] = !key[4];
    key[5] ^= 0xAC;
    key[6] = !key[6];
    key[7] = !key[7].rotate_right(3);
    key[8] = key[8].rotate_right(5);
    key[9] ^= 0x7F;
    key[10] = key[10].rotate_right(4) ^ 0xD6;
    key[11] ^= 0xCC;
    key
}

/// A common multiple of both key lengths the format uses, 7 and 12.
const BLOCK: usize = 84;

/// XOR `data` with `key`, starting the keystream at `position`.
///
/// `position` is not a file offset. DxLib passes:
///
/// - `0` for header blocks,
/// - the file's **uncompressed size** for its data,
/// - `size + bytes_already_written` when streaming an uncompressed file in chunks,
/// - `size + huffman_size` for the middle chunk of a split-Huffman file.
///
/// Getting it wrong produces plausible-looking garbage rather than an error, so it is worth
/// tracing at every call site.
pub fn apply(data: &mut [u8], key: &[u8], position: u64) {
    if key.is_empty() {
        return;
    }

    let first = (position % key.len() as u64) as usize;
    let mut stream = key.iter().cycle().skip(first);

    if !BLOCK.is_multiple_of(key.len()) {
        for (byte, key_byte) in data.iter_mut().zip(stream) {
            *byte ^= key_byte;
        }
        return;
    }

    // The keystream repeats every `BLOCK` bytes, and a fixed-size block vectorises.
    let mut block = [0u8; BLOCK];
    for (slot, key_byte) in block.iter_mut().zip(&mut stream) {
        *slot = *key_byte;
    }

    let (chunks, rest) = data.as_chunks_mut::<BLOCK>();
    for chunk in chunks {
        for (byte, key_byte) in chunk.iter_mut().zip(&block) {
            *byte ^= key_byte;
        }
    }
    for (byte, key_byte) in rest.iter_mut().zip(&block) {
        *byte ^= key_byte;
    }
}
