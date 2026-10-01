//! Recovering a Wolf Pro archive's DXA key.
//!
//! Non-Pro Wolf games all ship with one of a handful of hardcoded keys. Pro games derive a
//! per-game key instead, and hide the material in one of the "special files" in the data folder
//! (`Game.wolf`, `List.wolf`, `Data2.wolf`, ...). The file's first byte says which scheme:
//!
//! | First byte | Scheme | Crypt version |
//! |---|---|---|
//! | `0xA0` | Pro v1 (not implemented upstream either) | 1000 |
//! | `0xF1` | [`cc2`] - ChaCha20, keyed purely off the file's *size* | 0xC8 |
//! | anything else | [`v2`] - AES-decrypt the file, then sample bytes out of it | 1010 |

use crate::crypt::{
    KeyBuf,
    aes::{self, RoundKey},
    customrng::RngData,
    keystream::aes_key_gen,
};

/// Wolf Pro v2 key derivation (crypt version 1010).
pub mod v2 {
    use super::{KeyBuf, RngData, RoundKey, aes, aes_key_gen};

    /// Bytes of header the derivation skips past.
    pub const HEADER_SIZE: usize = 31;
    /// Where the AES-encrypted body starts. One byte before [`HEADER_SIZE`], deliberately.
    pub const AES_DATA_OFFSET: usize = 30;

    /// The seeds and key bytes derived from the carrier file's *length*.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Crypt {
        /// The four bytes appended after the key's NUL, which become the AES "Pro key".
        pub key_bytes: [u8; 4],
        /// Seeds for the RNG cascade.
        pub seed_bytes: [u8; 4],
        /// Body length AES covers.
        pub data_size: usize,
    }

    /// Derive the crypt parameters. Everything but `seed_bytes` comes from the length alone.
    ///
    /// Returns `None` when the file is shorter than its own header.
    #[must_use]
    pub fn init(data: &[u8]) -> Option<Crypt> {
        let data_size = data.len().checked_sub(HEADER_SIZE)?;
        let size = data_size as u32;

        let size_div = size / 3;
        let val1 = size_div.wrapping_add(71).wrapping_add(size_div >> 31);
        let val2 = size ^ 0x70;
        let val3 = size % 1200 + 152;
        let val4 = size.wrapping_mul(3).wrapping_add(85);

        Some(Crypt {
            key_bytes: [
                (val4 ^ val1) as u8,
                val3.wrapping_add(val2) as u8,
                val2.wrapping_sub(val4) as u8,
                val2.wrapping_mul(val4) as u8,
            ],
            seed_bytes: [
                val1.wrapping_add(u32::from(data[3])) as u8,
                val3.wrapping_add(u32::from(data[7])) as u8,
                val2.wrapping_add(u32::from(data[5])) as u8,
                val4.wrapping_add(u32::from(data[6])) as u8,
            ],
            data_size,
        })
    }

    /// AES-decrypt the carrier file's body in place.
    ///
    /// Note the RNG is seeded from `val1`/`val3` here, not from `seed_bytes` - [`aes_key_gen`]
    /// reseeds from `seed_bytes` itself, so only the latter actually matter.
    pub fn decrypt(data: &mut [u8], rd: &mut RngData) -> Option<Crypt> {
        let crypt = init(data)?;

        let mut round_key: RoundKey = aes::round_key();
        aes_key_gen(rd, crypt.seed_bytes, &mut round_key);

        let end = AES_DATA_OFFSET.checked_add(crypt.data_size)?;
        aes::ctr_xcrypt(data.get_mut(AES_DATA_OFFSET..end)?, &mut round_key);

        Some(crypt)
    }

    /// Recover the archive key from a Pro v2 carrier file.
    ///
    /// `data` is decrypted in place. The key is sampled at a stride `k` chosen to be coprime with
    /// the body length - the C++ writes that search as an open-coded Euclid inside a `for(;;)`.
    ///
    /// The returned key contains a **NUL in the middle**: DxLib reads the key string up to it,
    /// then picks the four bytes after it up as the AES "Pro key". [`ProKey`](super::ProKey)
    /// splits the two apart.
    pub fn calc_key(data: &mut [u8], rd: &mut RngData) -> Option<KeyBuf> {
        let crypt = decrypt(data, rd)?;
        if crypt.data_size == 0 {
            return None;
        }

        let mut k = i64::from(data[4]) + i64::from((u32::from(data[3]) * u32::from(data[6])) & 0x3FF);
        let key_len = usize::from(data[19]);

        // Advance k until gcd(data_size, k) <= 1.
        loop {
            let mut v1 = crypt.data_size as i64;
            let mut v2 = k;
            if k != 0 {
                while v2 != 0 {
                    let v3 = v1 % v2;
                    v1 = v2;
                    v2 = v3;
                }
            }
            if v1 <= 1 {
                break;
            }
            k += 1;
        }

        let base = AES_DATA_OFFSET + usize::from(data[7]);

        let mut key = KeyBuf::new();
        for i in 0..key_len {
            let at = ((i as i64 * k) as usize % crypt.data_size) + base;
            key.push(*data.get(at)?);
        }
        key.push(0);
        for b in crypt.key_bytes {
            key.push(b);
        }

        Some(key)
    }
}

/// Wolf Pro CC2 key derivation (crypt version `0xC8`).
pub mod cc2 {
    use super::KeyBuf;

    /// Bytes of the 64-byte key that form the ChaCha20 key.
    pub const CHACHA_KEY: core::ops::Range<usize> = 0..32;
    /// Bytes of the 64-byte key that form the ChaCha20 nonce. Note the gap: bytes 32 and 33 are
    /// skipped, so this starts at 34, not 32.
    pub const CHACHA_NONCE: core::ops::Range<usize> = 34..46;

    const MOD1: [u8; 4] = [0x3F, 0xA7, 0xD2, 0x1C];
    const MOD2: [u8; 4] = [0xB4, 0xE1, 0x9D, 0x58];
    const MOD3: [u8; 4] = [0x6A, 0x2B, 0x4C, 0x8E];

    /// The four dynamic bytes the key is grown from - a pure function of the carrier's length.
    #[must_use]
    pub const fn calc_dyn(carrier_len: u32) -> [u8; 4] {
        let size = carrier_len.wrapping_sub(31);

        let remainder = size % 0x064B;
        let x = size ^ 0x70;
        let sum = remainder + 152;
        let div4 = (size / 4) + 1285;
        let div2 = (size / 2) + 171;

        [
            (div4 ^ div2) as u8,
            x.wrapping_add(sum) as u8,
            x.wrapping_sub(div4) as u8,
            div4.wrapping_mul(x) as u8,
        ]
    }

    /// Derive the 64-byte key. It needs nothing but the carrier file's size.
    #[must_use]
    pub fn calc_key(carrier_len: u32) -> KeyBuf {
        let data = calc_dyn(carrier_len);

        let mut key = KeyBuf::new();
        for i in 0..64u32 {
            let index = (i % 4) as usize;
            let mut temp =
                data[index].wrapping_add(MOD2[index]) ^ MOD1[index].wrapping_add(17u32.wrapping_mul(i) as u8);

            temp = temp.rotate_right(if i % 2 == 0 { 5 } else { 2 });

            key.push(!(temp ^ data[index] ^ MOD3[index]));
        }
        key
    }
}

/// An archive key split into the parts DxLib reads separately.
///
/// The C++ hands DxLib a single NUL-embedded buffer and lets it slice; making the two halves
/// explicit removes a whole class of off-by-one from the porting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProKey {
    /// The key string proper - everything before the NUL.
    pub key: KeyBuf,
    /// The four bytes after the NUL, fed to `initAES128` as its "Pro key".
    pub pro_key: Option<[u8; 4]>,
}

impl ProKey {
    /// Split a [`KeyBuf`] produced by [`v2::calc_key`] at its embedded NUL.
    #[must_use]
    pub fn split(buf: &KeyBuf) -> Self {
        let bytes = buf.as_slice();
        match bytes.iter().position(|b| *b == 0) {
            Some(nul) => {
                let mut key = KeyBuf::new();
                for b in &bytes[..nul] {
                    key.push(*b);
                }
                let pro_key = bytes.get(nul + 1..nul + 5).and_then(|s| s.try_into().ok());
                Self { key, pro_key }
            }
            None => Self {
                key: *buf,
                pro_key: None,
            },
        }
    }
}
