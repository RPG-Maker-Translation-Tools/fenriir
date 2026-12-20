//! Transform a buffer with Wolf's variant of AES-CTR.
//!
//! Initialize a [`round_key`] with [`init_aes128`] using the archive password, Pro key and
//! crypt version. [`ctr_xcrypt`] advances the counter, so restart from the initial state to
//! undo it.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```
//! use fenriir::crypt::aes;
//!
//! let mut initial = aes::round_key();
//! aes::init_aes128(&mut initial, b"examplepassword", &[1, 2, 3, 4], 1010);
//! let mut data = *b"example";
//! let mut state = initial;
//! aes::ctr_xcrypt(&mut data, &mut state);
//! aes::ctr_xcrypt(&mut data, &mut initial);
//! assert_eq!(&data, b"example");
//! ```

use crate::crypt::is_v35;

/// Bytes of an AES-128 key.
pub const KEY_SIZE: usize = 16;
/// Bytes of the counter block.
pub const IV_SIZE: usize = 16;
/// Bytes of the expanded key schedule.
pub const KEY_EXP_SIZE: usize = 176;
/// Bytes of a [`RoundKey`]: the schedule with the live counter appended.
pub const ROUND_KEY_SIZE: usize = KEY_EXP_SIZE + IV_SIZE;
/// Bytes of the archive header password `initAES128` derives from.
pub const PW_SIZE: usize = 15;

const NK: usize = 4;
const NB: usize = 4;
const NR: usize = 10;
const BLOCK_LEN: usize = 16;

/// An expanded key schedule with the counter block living in its tail.
///
/// The counter is stored inside the same buffer because [`ctr_xcrypt`] advances it in place, so a
/// round key is consumed by encryption rather than merely read - reuse it and you continue the
/// keystream rather than restarting it. That is exactly what the C++ does, and several call sites
/// depend on it.
pub type RoundKey = [u8; ROUND_KEY_SIZE];

/// A fresh, zeroed round key.
#[must_use]
pub const fn round_key() -> RoundKey {
    [0; ROUND_KEY_SIZE]
}

#[rustfmt::skip]
const SBOX: [u8; 256] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
];

const RCON: [u8; 11] = [0x8D, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

/// Expand a 16-byte key into `round_key`'s first [`KEY_EXP_SIZE`] bytes.
///
/// The counter tail is left alone, so this can be called on a round key whose IV is already set.
pub fn key_expansion(round_key: &mut RoundKey, key: &[u8; KEY_SIZE]) {
    round_key[..KEY_SIZE].copy_from_slice(key);

    for i in NK..NB * (NR + 1) {
        let k = (i - 1) * 4;
        let mut tempa = [round_key[k], round_key[k + 1], round_key[k + 2], round_key[k + 3]];

        if i % NK == 0 {
            tempa.rotate_left(1);

            // The three lines after the first are WolfRPG's, not AES's.
            tempa[0] = SBOX[tempa[0] as usize] ^ RCON[i / NK];
            tempa[1] = SBOX[tempa[1] as usize] >> 4;
            tempa[2] = !SBOX[tempa[2] as usize];
            tempa[3] = SBOX[tempa[3] as usize].rotate_right(7);
        }

        let j = i * 4;
        let k = (i - NK) * 4;
        for b in 0..4 {
            round_key[j + b] = round_key[k + b] ^ tempa[b];
        }
    }
}

/// Derive the key and counter from an archive header password, then expand them into `round_key`.
///
/// `pro_key` is the four extra bytes Wolf Pro appends after its key string's NUL; pass zeros when
/// there is none, as the C++ does.
pub fn init_aes128(round_key: &mut RoundKey, pwd: &[u8; PW_SIZE], pro_key: &[u8; 4], crypt_version: u16) {
    let mut key = [0u8; KEY_SIZE];
    let mut iv = [0u8; IV_SIZE];

    // Every branch also accumulates into byte 15 of each buffer, which the loops above never
    // reach - that is why the loops run to PW_SIZE (15) and not KEY_SIZE (16).
    if is_v35(crypt_version) {
        for i in 0..PW_SIZE {
            let pro_key_elem = u32::from(pro_key[i % 4]);
            let iu = i as u32;

            let pw_idx_key = ((iu * (pro_key_elem % 5 + 7)) ^ (3 * u32::from(pwd[i]))) % PW_SIZE as u32;
            let pw_idx_iv = ((iu * ((u32::from(pro_key[(i + 1) % 4]) % 7) + 0xB)) ^ (5 * u32::from(pwd[(i + 3) % 15])))
                % PW_SIZE as u32;

            key[i] ^= (((iu ^ pro_key_elem) + (u32::from(pwd[pw_idx_key as usize]) << (i % 3))) % 0xFB) as u8;
            iv[i] ^= (((u32::from(pwd[pw_idx_iv as usize]) >> (i % 2)) + ((iu * iu) ^ u32::from(pro_key[(i + 2) % 4])))
                % 0xF6) as u8;

            key[PW_SIZE] ^= ((7 * (u32::from(pwd[i]) + ((iu + 1) ^ pro_key_elem))) % 0xFD) as u8;
            // The C++ narrows to uint16_t before multiplying; the subtraction can go negative.
            let narrowed = u32::from(pwd[i]).wrapping_sub((iu * 2) ^ u32::from(pro_key[(i + 2) % 4])) as u16;
            iv[PW_SIZE] ^= ((11 * u32::from(narrowed)) % 0x100) as u8;
        }
    } else if crypt_version == 0x3F2 {
        for i in 0..PW_SIZE {
            let iu = i as u32;
            key[i] ^= ((u32::from(pwd[(i * 7) % 0xF]) + u32::from(pro_key[i & 3])).wrapping_mul(iu * iu)) as u8;
            iv[i] ^= ((u32::from(pwd[(i * 11) % 0xF]) + u32::from(pro_key[(i + 2) % 4])).wrapping_sub(iu * iu)) as u8;

            key[PW_SIZE] ^= ((iu * 3) + u32::from(pwd[i]) + u32::from(pro_key[i & 3])) as u8;
            iv[PW_SIZE] ^= ((iu * 5) + u32::from(pwd[i]) + u32::from(pro_key[(i + 2) % 4])) as u8;
        }
    } else {
        for i in 0..PW_SIZE {
            let iu = i as u32;
            key[i] ^= (u32::from(pwd[(i * 7) % 0xF]) + iu * iu) as u8;
            iv[i] ^= (u32::from(pwd[(i * 11) % 0xF]).wrapping_sub(iu * iu)) as u8;

            key[PW_SIZE] ^= (u32::from(pwd[i]) + (iu * 3)) as u8;
            iv[PW_SIZE] ^= (u32::from(pwd[i]) + (iu * 5)) as u8;
        }
    }

    for (k, (key_idx, iv_idx)) in [(0, 10), (4, 1), (8, 4), (12, 7)].into_iter().enumerate() {
        key[key_idx] ^= pro_key[k];
        iv[iv_idx] ^= pro_key[k];
    }

    key_expansion(round_key, &key);
    round_key[KEY_EXP_SIZE..].copy_from_slice(&iv);
}

fn add_round_key(state: &mut [u8; BLOCK_LEN], round: usize, round_key: &RoundKey) {
    for (i, b) in state.iter_mut().enumerate() {
        *b ^= round_key[round * KEY_SIZE + i];
    }
}

fn sub_bytes(state: &mut [u8; BLOCK_LEN]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

const fn shift_rows(state: &mut [u8; BLOCK_LEN]) {
    let temp = state[1];
    state[1] = state[5];
    state[5] = state[9];
    state[9] = state[13];
    state[13] = temp;

    state.swap(2, 10);
    state.swap(6, 14);

    let temp = state[3];
    state[3] = state[15];
    state[15] = state[11];
    state[11] = state[7];
    state[7] = temp;
}

#[inline]
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1B)
}

fn mix_columns(state: &mut [u8; BLOCK_LEN]) {
    for col in state.as_chunks_mut::<4>().0 {
        let t = col[0];
        let tmp = col[1] ^ col[0] ^ col[2] ^ col[3];

        col[0] ^= tmp ^ xtime(col[1] ^ col[0]);
        col[1] ^= tmp ^ xtime(col[2] ^ col[1]);
        col[2] ^= tmp ^ xtime(col[2] ^ col[3]);
        col[3] ^= tmp ^ xtime(col[3] ^ t);
    }
}

fn cipher(state: &mut [u8; BLOCK_LEN], round_key: &RoundKey) {
    add_round_key(state, 0, round_key);

    for round in 1..NR {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round, round_key);
    }

    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, NR, round_key);
}

/// XOR `data` with the CTR keystream, advancing `round_key`'s counter as it goes.
///
/// Encryption and decryption are the same operation. The counter is big-endian and lives in
/// `round_key`'s tail, so consecutive calls continue one keystream.
pub fn ctr_xcrypt(data: &mut [u8], round_key: &mut RoundKey) {
    let mut state = [0u8; BLOCK_LEN];
    let mut bi = BLOCK_LEN;

    for byte in data.iter_mut() {
        if bi == BLOCK_LEN {
            state.copy_from_slice(&round_key[KEY_EXP_SIZE..]);
            cipher(&mut state, round_key);

            for iv_byte in round_key[KEY_EXP_SIZE..].iter_mut().rev() {
                if *iv_byte == 0xFF {
                    *iv_byte = 0;
                    continue;
                }
                *iv_byte += 1;
                break;
            }
            bi = 0;
        }

        *byte ^= state[bi];
        bi += 1;
    }
}
