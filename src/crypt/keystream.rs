//! Transform Wolf archive chunks with a shared key table. Initialize [`special_key`]
//! with [`init_key`] once, then pass each chunk's starting position and the same
//! crypt version to [`apply`].
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```
//! use fenriir::crypt::keystream;
//!
//! let mut key = keystream::special_key();
//! keystream::init_key(&mut key, 331, b"examplepassword", None, false, b"demo");
//! let mut chunk = *b"example";
//! keystream::apply(&key, &mut chunk, 64, 331);
//! keystream::apply(&key, &mut chunk, 64, 331);
//! assert_eq!(&chunk, b"example");
//! ```

use crate::{
    crypt::{
        aes::{self, RoundKey},
        customrng::{RngData, a_lot_of_rng_stuff, run_chain},
        is_v35,
    },
    rng::MsvcRand,
};

/// Bytes of the keystream table: three 256-byte planes.
pub const KEY_SIZE: usize = 768;

/// The keystream table.
pub type SpecialKey = [u8; KEY_SIZE];

/// A fresh, zeroed keystream table.
#[must_use]
pub const fn special_key() -> SpecialKey {
    [0; KEY_SIZE]
}

/// XOR `data` with the keystream, as it stands `start` bytes into the archive.
///
/// The three plane counters derive from the absolute position, so a chunk can be decrypted
/// without touching what came before it. The v3.5 variant folds the table down to two planes
/// through a `key[i % 256] ^ (7 * i)` remix and drops the third counter entirely.
pub fn apply(key: &SpecialKey, data: &mut [u8], start: i64, crypt_version: u16) {
    // As unsigned, so a position from a corrupt size stays inside the table; 256 divides 2^64.
    let start = start as u64;
    let mut v1 = (start % 256) as usize;
    let mut v2 = (start / 256 % 256) as usize;

    // Only the first counter changes within a run of up to 256 bytes, so each run is one XOR of two
    // slices against a constant, which vectorises.
    let mut rest = data;

    if is_v35(crypt_version) {
        let mut modded = [0u8; 512];
        for (i, b) in modded.iter_mut().enumerate() {
            *b = key[i % 256] ^ (7u32.wrapping_mul(i as u32) as u8);
        }

        while !rest.is_empty() {
            let (run, tail) = rest.split_at_mut(rest.len().min(256 - v1));
            let high = modded[v2 + 256];
            for (byte, low) in run.iter_mut().zip(&modded[v1..256]) {
                *byte ^= low ^ high;
            }
            rest = tail;
            v1 = 0;
            v2 = (v2 + 1) % 256;
        }
    } else {
        let mut v3 = (start / 0x10000 % 256) as usize;

        while !rest.is_empty() {
            let (run, tail) = rest.split_at_mut(rest.len().min(256 - v1));
            let high = key[v2 + 256] ^ key[v3 + 512];
            for (byte, low) in run.iter_mut().zip(&key[v1..256]) {
                *byte ^= low ^ high;
            }
            rest = tail;
            v1 = 0;
            v2 += 1;
            if v2 == 256 {
                v2 = 0;
                v3 = (v3 + 1) % 256;
            }
        }
    }
}

/// Bytes of the salt [`calc_salt`] produces.
pub const SALT_SIZE: usize = 128;

/// Tile `s` into a 128-byte salt, adding the repetition index to each byte.
///
/// An empty `s`, which the C++ divides by zero on, gives an all-zero salt.
#[must_use]
pub fn calc_salt(s: &[u8]) -> [u8; SALT_SIZE] {
    let len = s.len();
    let mut salt = [0u8; SALT_SIZE];
    if len == 0 {
        return salt;
    }
    for (i, b) in salt.iter_mut().enumerate() {
        *b = ((i / len) as u8).wrapping_add(s[i % len]);
    }
    salt
}

/// Build the keystream table from an archive header's 15 password bytes.
///
/// `pro_key` is Wolf Pro's four extra key bytes. `key_string` is the archive key string, used
/// only when `other` is set - and ignored even then for crypt version `0x15E`, which salts with
/// the literal `"958"` instead.
///
/// The C++ finishes the `other` path by running [`apply`] over the caller's data; that step is
/// left to the caller here, so this function does one thing.
#[allow(clippy::too_many_lines)]
pub fn init_key(
    key: &mut SpecialKey,
    crypt_version: u16,
    pw: &[u8; 15],
    pro_key: Option<&[u8; 4]>,
    other: bool,
    key_string: &[u8],
) {
    let mut fac = [0u8; 3];

    let s0 = u32::from(pw[2]);
    let s1 = u32::from(pw[5]);
    let s2 = u32::from(pw[12]);
    let mut s3 = 0u8;

    // Same digest either way, but over a different length and with a different rotation.
    let (len, rot) = if other { (pw[8] / 4, 2) } else { (pw[11] / 3, 3) };
    for i in 0..len {
        s3 = i ^ (s3 ^ pw[usize::from(i) % 15]).rotate_right(rot);
    }

    let mut rng = MsvcRand::new(s0.wrapping_mul(s1).wrapping_add(s2).wrapping_add(u32::from(s3)));

    fac[usize::from(s3) % 3] = (rng.next() % 256) as u8;
    if !other && is_v35(crypt_version) {
        fac[1] = (rng.next() % 0xFB) as u8;
    }

    for i in 0..256 {
        // `rand()` never exceeds 0x7FFF, so this is always positive despite the C++ using int16_t.
        let rn = rng.next() as u16;

        key[i] = fac[0] ^ (rng.next() & 0xFF) as u8;
        key[i + 256] = fac[1] ^ (rn >> 8) as u8;
        key[i + 512] = fac[2] ^ rn as u8;
    }

    if let Some(pro_key) = pro_key {
        for j in 0..128 {
            let rn = rng.next() as u16;
            key[j] ^= s3 ^ pro_key[2] ^ (rn >> 8) as u8;
            key[j + 256] ^= s3 ^ pro_key[0] ^ rn as u8;
        }
    }

    if !other {
        return;
    }

    let salt = calc_salt(if crypt_version == 0x15E {
        b"958".as_slice()
    } else {
        key_string
    });

    let mod_factor: u8 = if is_v35(crypt_version) {
        s3 = s3.wrapping_add(0x22);
        16
    } else {
        7
    };

    // Cases 7 and 8 are unreachable while mod_factor is 7, which is how the pre-v3.5 versions
    // stay compatible with a table this loop otherwise rewrites.
    let case_7_8_applies = crypt_version >= 0x154 && !(0x3E8..0x3FC).contains(&crypt_version);

    for i in 0..3usize {
        let mut t = i32::from(s3);

        for j in 0..256usize {
            let mut skip = false;

            let cur_s = salt[j & 0x7F];
            let cur_s2 = salt[(j + i) % 0x80];
            let cur_k = key[i * 256 + j];
            let s_xor_k = cur_s ^ cur_k;

            let round = ((u32::from(cur_s2) | (u32::from(cur_s) << 8)) % u32::from(mod_factor)) as u8;

            let mut new_k = s_xor_k;

            match round {
                1 => {
                    if cur_s2.is_multiple_of(0xB) {
                        new_k = cur_k;
                    }
                }
                2 => {
                    if cur_s.is_multiple_of(0x1D) {
                        new_k = !s_xor_k;
                    }
                }
                3 => {
                    if (usize::from(round) + j) % 0x25 == 0 {
                        new_k = cur_s2 ^ s_xor_k;
                    }
                }
                4 => {
                    if (u32::from(cur_s) + u32::from(cur_s2)) % 97 == 0 {
                        new_k = cur_s.wrapping_add(s_xor_k);
                    }
                }
                5 => {
                    if (j * usize::from(round)) % 0x7B == 0 {
                        new_k = s_xor_k ^ t as u8;
                    }
                }
                6 => {
                    if cur_s == 0xFF && cur_s2 == 0 {
                        new_k = 0;
                        skip = true;
                    }
                }
                7 => {
                    if case_7_8_applies && ((usize::from(round) + j) % 0x33 == 0 || crypt_version >= 0x3FC) {
                        new_k ^= cur_s;
                    }
                }
                8 if case_7_8_applies && (cur_s.is_multiple_of(0x1D) || crypt_version >= 0x3FC) => new_k ^= cur_s,
                _ => {}
            }

            if (j + i) % (usize::from(cur_s % 5) + 1) == 0 {
                new_k ^= t as u8;
            } else if skip {
                new_k = !s_xor_k;
            }

            key[i * 256 + j] = new_k;
            t = t.wrapping_add(i as i32);
        }
    }
}

/// Descramble the four 64-bit address fields in a DXA v8 header.
///
/// Operates on the header's bytes 8..40 in place, in 16-bit words, descending within each group
/// of four. `data` must be at least 40 bytes.
pub fn crypt_addresses(data: &mut [u8], key: &[u8; 15], crypt_version: u16) {
    debug_assert!(data.len() >= 40, "header too short for its address fields");

    let word = |data: &mut [u8], index: usize, value: u16| {
        let at = index * 2;
        let cur = u16::from_le_bytes([data[at], data[at + 1]]);
        data[at..at + 2].copy_from_slice(&(cur ^ value).to_le_bytes());
    };

    if is_v35(crypt_version) {
        let seed = 0xC + u32::from(key[9]) * u32::from(key[10]) + u32::from(key[3]);
        let mut rng = MsvcRand::new(seed);

        let mut base = 4usize;
        for _ in 0..2 {
            for j in (0..4).rev() {
                word(data, base + j, rng.next() as u16);
            }
            base += 4;
        }

        // Two 32-bit words, built out of three draws with a deliberately lossy OR.
        let r0 = u64::from(rng.next()) << 17;
        let r1 = u64::from(rng.next()) << 31;
        let v0 = (r0 as u32) | (r1 as u32) | rng.next();
        let v1 = ((r0 >> 32) as u32) | ((r1 >> 32) as u32);

        for (i, v) in [v0, v1].into_iter().enumerate() {
            let at = base * 2 + i * 4;
            let cur = u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
            data[at..at + 4].copy_from_slice(&(cur ^ v).to_le_bytes());
        }

        base += 4;
        for j in (0..4).rev() {
            word(data, base + j, rng.next() as u16);
        }
    } else {
        let mut rng = MsvcRand::new(u32::from(key[0]) + u32::from(key[7]) * u32::from(key[12]));

        let mut base = 4usize;
        for _ in 0..4 {
            for j in (0..4).rev() {
                word(data, base + j, rng.next() as u16);
            }
            base += 4;
        }
    }
}

/// Derive an AES key and IV from a [`RngData`] table and four seed bytes.
///
/// Fills the table, folds 48 bytes out of it, shuffles those bytes by a `rand()`-driven
/// swap pass, and takes the first 32 as key and IV. The trailing 16 are computed and discarded.
pub fn aes_key_gen(rd: &mut RngData, seed_bytes: [u8; 4], round_key: &mut RoundKey) {
    run_chain(rd, u32::from(seed_bytes[0]), u32::from(seed_bytes[1]));

    let mut crypt_data = [0u8; RngData::DATA_LEN];
    for i in 0..RngData::DATA_LEN {
        let a2 = (i as u32).wrapping_add(u32::from(seed_bytes[3]));
        let a3 = u32::from(seed_bytes[2]).wrapping_sub(i as u32);
        a_lot_of_rng_stuff(rd, a2, a3, i, &mut crypt_data);
    }

    let mut indexes = [0u8; RngData::DATA_LEN];
    for (i, slot) in indexes.iter_mut().enumerate() {
        *slot = i as u8;
    }

    let mut rng = MsvcRand::new(u32::from(seed_bytes[1] ^ seed_bytes[2]));
    for i in 0..RngData::DATA_LEN {
        let target = (rng.next() % RngData::DATA_LEN as u32) as usize;
        indexes.swap(i, target);
    }

    let mut res = [0u8; RngData::DATA_LEN];
    for (out, index) in res.iter_mut().zip(indexes) {
        *out = crypt_data[index as usize];
    }

    let mut key = [0u8; aes::KEY_SIZE];
    key.copy_from_slice(&res[..aes::KEY_SIZE]);
    aes::key_expansion(round_key, &key);
    round_key[aes::KEY_EXP_SIZE..].copy_from_slice(&res[aes::KEY_SIZE..aes::KEY_SIZE + aes::IV_SIZE]);
}
