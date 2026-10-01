//! Recovering the Wolf Pro editor's project password from `BasicData/Game.dat`.
//!
//! Only Pro v2 is implemented, because only Pro v2 is implemented upstream: v1 lives in
//! `WolfPro.cpp`'s own ad-hoc code and v3.5 is genuinely unrecoverable - UberWolf returns the
//! literal string `"NOT POSSIBLE FOR WolfRPG v3.5"` there.
//!
//! The password is not stored; a 128-byte blob derived from it is. The blob is the password tiled
//! to 128 bytes with a `+1` ramp per repetition, so recovery is a search over key lengths rather
//! than a decryption.

use crate::crypt::{
    KeyBuf,
    aes::{self, RoundKey},
    customrng::RngData,
    datadecrypt::{GAME_DAT_SEEDS, v3_3},
    keystream::aes_key_gen,
};

/// Bytes of the stored blob.
pub const ENCRYPTED_KEY_SIZE: usize = 128;
/// Shortest key length the search considers. A shorter password is simply not findable.
pub const MIN_KEY_LEN: usize = 4;

/// Where the blob sits in a decrypted `Game.dat`.
const KEY_OFFSET: usize = 0xF;

/// Whether `key`, tiled by the storage rule, reproduces `blob` exactly.
#[must_use]
pub fn validate_key(key: &[u8], blob: &[u8; ENCRYPTED_KEY_SIZE]) -> bool {
    if key.is_empty() || key.len() > ENCRYPTED_KEY_SIZE {
        return false;
    }

    blob.iter()
        .enumerate()
        .all(|(i, want)| ((i / key.len()) as u8).wrapping_add(key[i % key.len()]) == *want)
}

/// Search for the key length that makes `blob` consistent, and return that prefix.
///
/// Returns `None` when no length in `MIN_KEY_LEN..ENCRYPTED_KEY_SIZE` fits - which is the normal
/// outcome for anything that is not actually a Wolf Pro key blob.
#[must_use]
pub fn find_key(blob: &[u8; ENCRYPTED_KEY_SIZE]) -> Option<KeyBuf> {
    for len in MIN_KEY_LEN..ENCRYPTED_KEY_SIZE {
        if validate_key(&blob[..len], blob) {
            let mut key = KeyBuf::new();
            for b in &blob[..len] {
                key.push(*b);
            }
            return Some(key);
        }
    }
    None
}

/// Recover the protection key from a Pro v2 `Game.dat`, decrypting `data` in place.
///
/// Two AES passes: the first is the ordinary Wolf 3.3 file decryption, whose output supplies the
/// seeds for the second, which uncovers the blob at offset `0xF`.
///
/// Returns `None` if the file is too short or carries no recoverable key.
pub fn calc_key(data: &mut [u8], rd: &mut RngData) -> Option<KeyBuf> {
    let crypt = v3_3::decrypt(data, rd, GAME_DAT_SEEDS)?;

    // The second pass reuses the key bytes the first uncovered as its seeds.
    let mut round_key: RoundKey = aes::round_key();
    aes_key_gen(rd, crypt.key_bytes, &mut round_key);

    let mut blob: [u8; ENCRYPTED_KEY_SIZE] = data.get(KEY_OFFSET..KEY_OFFSET + ENCRYPTED_KEY_SIZE)?.try_into().ok()?;
    aes::ctr_xcrypt(&mut blob, &mut round_key);

    find_key(&blob)
}
