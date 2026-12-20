//! Recover the editor password from a v2 `Game.dat` with [`calc_key`].
//!
//! If you already have the password block, use [`find_key`] or check a candidate with
//! [`validate_key`]. For version detection use [`crate::pro::protection_key`].
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```no_run
//! use fenriir::crypt::{customrng::RngData, protkey};
//!
//! let mut data = std::fs::read("Game.dat")?;
//! let key = protkey::calc_key(&mut data, &mut RngData::new());
//! println!("Password recovered: {}", key.is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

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
