//! Decrypt project data in place with [`v2_0`], [`v3_3`] or [`v3_5`] when you know the file
//! generation.
//!
//! For automatic detection and decompression, use
//! [`Decoded::load`](crate::rpg::coder::Decoded::load). For 2.x, take the seeds from the header
//! and pass only the payload to the cipher.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::crypt::datadecrypt::{GAME_DAT_SEEDS, v2_0};
//!
//! let header = [7, 1, 2, 3, 4, 5, 6, 7, 8, 9];
//! let seeds = GAME_DAT_SEEDS.map(|index| header[index]);
//! let mut payload = *b"example";
//! v2_0::decrypt(&mut payload, seeds);
//! ```

use crate::{
    crypt::{
        aes::{self, RoundKey},
        customrng::RngData,
        keystream::aes_key_gen,
        sha512,
    },
    rng::{MsvcRand, Mt19937, XorShift32, gen_mt_seed},
};

/// Which three header bytes a file's decryption seeds come from.
///
/// `Game.dat` uses `{0, 8, 6}`; everything else uses `{0, 3, 9}`.
pub type SeedIndices = [usize; 3];

/// `Game.dat`'s seed indices.
pub const GAME_DAT_SEEDS: SeedIndices = [0, 8, 6];
/// The seed indices every other data file uses.
pub const DEFAULT_SEEDS: SeedIndices = [0, 3, 9];

/// Bytes of the crypt header that precedes an encrypted Wolf 2.x file's payload.
pub const CRYPT_HEADER_SIZE: usize = 10;

pub mod v2_0 {
    //! Use [`encrypt`] and [`decrypt`] on the payload of a Wolf 2.x file.
    //! Keep the same three seed bytes for both calls.
    //!
    //! ```
    //! use fenriir::crypt::datadecrypt::v2_0;
    //!
    //! let mut payload = *b"map data";
    //! let seeds = [10, 20, 30];
    //! v2_0::encrypt(&mut payload, seeds);
    //! v2_0::decrypt(&mut payload, seeds);
    //! assert_eq!(&payload, b"map data");
    //! ```

    use super::MsvcRand;

    /// Byte strides of the three XOR passes.
    const INTERVALS: [usize; 3] = [1, 2, 5];

    /// Decrypt `data` in place, given the three seed *values* read from the file's crypt header.
    ///
    /// Three passes over the same buffer, each seeded separately and each skipping a different
    /// number of bytes, so most bytes are XORed more than once.
    pub fn decrypt(data: &mut [u8], seeds: [u8; 3]) {
        for (seed, stride) in seeds.into_iter().zip(INTERVALS) {
            let mut rng = MsvcRand::new(u32::from(seed));
            for byte in data.iter_mut().step_by(stride) {
                *byte ^= rng.next_shr12();
            }
        }
    }

    /// Encrypt `data` in place, given the same three seed values.
    ///
    /// All three passes are plain XOR into the same buffer, so they commute and the scheme is its
    /// own inverse - this is [`decrypt`] under the name that reads correctly at an encode site.
    pub fn encrypt(data: &mut [u8], seeds: [u8; 3]) {
        decrypt(data, seeds);
    }
}

pub mod v3_3 {
    //! Decrypt Wolf 3.3 Pro data with [`decrypt`]. Pass the entire file, including
    //! its header, and select the seed indices for the file type. Use [`encrypt`]
    //! with the same indices to write it back.
    //!
    //! ```no_run
    //! use fenriir::crypt::{customrng::RngData, datadecrypt::{GAME_DAT_SEEDS, v3_3}};
    //!
    //! let mut bytes = std::fs::read("Game.dat")?;
    //! let mut state = RngData::new();
    //! v3_3::decrypt(&mut bytes, &mut state, GAME_DAT_SEEDS).ok_or("invalid Game.dat")?;
    //! # Ok::<(), Box<dyn std::error::Error>>(())
    //! ```

    use super::{Mt19937, RngData, RoundKey, SeedIndices, aes, aes_key_gen, gen_mt_seed};

    /// Bytes into the file at which the AES-encrypted body starts.
    pub const AES_DATA_OFFSET: usize = 20;
    /// The most bytes AES ever covers here, however long the file is.
    pub const MAX_AES_SIZE: usize = 326;

    /// What [`init`] recovered alongside decrypting the header.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Crypt {
        /// The four key bytes lifted out of the decrypted header.
        pub key_bytes: [u8; 4],
        /// The four seed bytes derived from them.
        pub seed_bytes: [u8; 4],
        /// How many bytes of the body AES covers.
        pub data_size: usize,
    }

    /// XOR from offset `0xA` with a 128-word MT19937 keystream.
    ///
    /// Only the low byte of each word is used - the C++ XORs a `uint32_t` into a `uint8_t`.
    pub fn rng_decrypt(data: &mut [u8], seed: u32) {
        const NUM_RNDS: usize = 128;

        let mut mt = Mt19937::new(seed);
        let mut rnds = [0u32; NUM_RNDS];
        for r in &mut rnds {
            *r = mt.next();
        }

        for (i, byte) in data.iter_mut().enumerate().skip(0xA) {
            *byte ^= rnds[i % NUM_RNDS] as u8;
        }
    }

    /// The MT19937 seed, from the three header bytes at `seed_indices`.
    ///
    /// Every index is below `0xA`, so these bytes survive both the MT pass and AES untouched -
    /// which is what lets the encode direction recompute the same seed from decrypted data.
    const fn mt_seed(data: &[u8], seed_indices: SeedIndices) -> u32 {
        gen_mt_seed([data[seed_indices[0]], data[seed_indices[1]], data[seed_indices[2]]])
    }

    /// Read the AES key material out of an already-plaintext header.
    fn crypt_params(data: &[u8]) -> Option<Crypt> {
        let data_size = (data.len() - AES_DATA_OFFSET).min(MAX_AES_SIZE);

        let key_bytes: [u8; 4] = data.get(0xB..0xF)?.try_into().ok()?;
        let d7 = data[7];

        let seed_bytes = [
            d7.wrapping_add(3u8.wrapping_mul(key_bytes[0])),
            key_bytes[1] ^ key_bytes[2],
            key_bytes[3] ^ d7,
            key_bytes[2].wrapping_add(d7).wrapping_sub(key_bytes[0]),
        ];

        Some(Crypt {
            key_bytes,
            seed_bytes,
            data_size,
        })
    }

    /// Undo the MT19937 layer and derive the AES seeds from what it reveals.
    ///
    /// Returns `None` if `data` is too short to hold the header this reads, or a seed index is not
    /// below `0xA`.
    pub fn init(data: &mut [u8], seed_indices: SeedIndices) -> Option<Crypt> {
        if data.len() < AES_DATA_OFFSET + 1 || seed_indices.iter().any(|&index| index >= 0xA) {
            return None;
        }

        let seed = mt_seed(data, seed_indices);
        rng_decrypt(data, seed);

        crypt_params(data)
    }

    /// Full decryption: [`init`], then AES-128-CTR over the body.
    ///
    /// Returns `None` if `data` is too short.
    pub fn decrypt(data: &mut [u8], rd: &mut RngData, seed_indices: SeedIndices) -> Option<Crypt> {
        let crypt = init(data, seed_indices)?;

        let mut round_key: RoundKey = aes::round_key();
        aes_key_gen(rd, crypt.seed_bytes, &mut round_key);

        let end = AES_DATA_OFFSET + crypt.data_size;
        aes::ctr_xcrypt(&mut data[AES_DATA_OFFSET..end], &mut round_key);

        Some(crypt)
    }

    /// The inverse of [`decrypt`]: AES-128-CTR over the body, then the MT19937 layer.
    ///
    /// Both layers are XOR streams, so each is its own inverse; only the order flips. The key
    /// material is read straight off the plaintext header, which is where [`init`] would have
    /// found it after its MT pass.
    ///
    /// Returns `None` as [`init`] does.
    pub fn encrypt(data: &mut [u8], rd: &mut RngData, seed_indices: SeedIndices) -> Option<Crypt> {
        if data.len() < AES_DATA_OFFSET + 1 || seed_indices.iter().any(|&index| index >= 0xA) {
            return None;
        }

        let crypt = crypt_params(data)?;

        let mut round_key: RoundKey = aes::round_key();
        aes_key_gen(rd, crypt.seed_bytes, &mut round_key);

        let end = AES_DATA_OFFSET + crypt.data_size;
        aes::ctr_xcrypt(&mut data[AES_DATA_OFFSET..end], &mut round_key);

        let seed = mt_seed(data, seed_indices);
        rng_decrypt(data, seed);

        Some(crypt)
    }
}

// Wolf 3.5 Pro `BasicData` decryption.
//
// Bytes 15..143 of a protected file hold the 128-char hex digest the editor checks an entered
// protect key against. Decryption never reads it: the AES key comes from the header and a static
// salt alone. Traced in a debugger on 3.711 (every call into the editor's SHA-512 wrapper logged,
// then matched against the files it wrote), the digest is
//
// ```text
// sha512::digest(sha512::hash(key ‖ K ‖ static_salt))
// ```
//
// - `key` is the protect key as plain ASCII;
// - `static_salt` is [`static_salt`], the same one the AES key uses - though `K` turns out to be
//   independent of it: four files of three different kinds have been confirmed sharing one `K`;
// - `K` is four bytes the editor derives per file, each only six bits wide (`0x20` plus the low
//   six bits - every byte seen so far, 40 of them across ten files, falls in `0x20..=0x5F`).
//   Files sharing a [`calc_dyn_salt`] value share `K`, and the editor recomputes it on load to
//   check the key, so it comes from the file - but how is still unknown. It is built somewhere in
//   a long chain of opaque-predicate-guarded decoy code that precedes the per-file dispatch call
//   in `EditorPro.exe` 3.711 (not inside `FUN_009aab00`, which is shared, generic hash-wrapper
//   machinery with no `K`-specific arithmetic of its own), and is not a simple byte-wise function
//   of the dyn salt, nor any PRNG/seed/mapping combination tried against three full-header pairs.
//
// Observed pairs, dyn salt -> `K`: `653cd20c -> 413f3528`, `705622b8 -> 3a304056`,
// `2c9af3e7 -> 532f3e24`, `4220c422 -> 2a402848`, `2b1dc7cf -> 535c273a`,
// `bb513170 -> 34585b4a`. Until `K` is derived, a key can be checked against a file only with that
// file's `K` in hand (or brute-forced per file via [`crate::pro::find_k`]), and the key itself
// stays unrecoverable.
//
// [`calc_dyn_salt`]: crate::crypt::sha512::calc_dyn_salt
// [`static_salt`]: crate::crypt::datadecrypt::v3_5::FileKind::static_salt

pub mod v3_5 {
    //! Check Wolf 3.5 Pro data with [`is_protected`]. Choose the matching [`FileKind`]
    //! and call [`decrypt`] to get the payload offset. For a complete file with its
    //! signature restored, use [`crate::pro::unprotect::v35_dat`].
    //!
    //! ```no_run
    //! use fenriir::crypt::datadecrypt::v3_5::{self, FileKind};
    //!
    //! let mut data = std::fs::read("Game.dat")?;
    //! if v3_5::is_protected(&data) {
    //!     let start = v3_5::decrypt(&mut data, FileKind::GameDat).ok_or("invalid Game.dat")?;
    //!     println!("{} payload bytes", data[start..].len());
    //! }
    //! # Ok::<(), Box<dyn std::error::Error>>(())
    //! ```

    use super::{RoundKey, SeedIndices, XorShift32, aes, sha512};

    /// Bytes into the file at which the AES-encrypted body starts.
    pub const AES_DATA_OFFSET: usize = 20;
    /// The 15-byte header plus the 128-byte hash that get stripped and replaced by a magic.
    pub const PRO_SPECIAL_SIZE: usize = 143;

    const KEY_START_OFFSET: usize = 12;
    const IV_START_OFFSET: usize = 73;

    /// Which kind of data file is being decrypted; selects the static salt and the magic bytes
    /// that replace the stripped header.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum FileKind {
        /// `Game.dat`.
        GameDat,
        /// `CommonEvent.dat`.
        CommonEvent,
        /// `DataBase.dat` and its siblings.
        DataBase,
        /// `TileSetData.dat`.
        TileSetData,
    }

    impl FileKind {
        /// The static salt mixed into this kind's SHA-512 password.
        #[must_use]
        pub const fn static_salt(self) -> &'static [u8] {
            match self {
                Self::GameDat => b"basicD1",
                Self::CommonEvent => b"Commo2",
                Self::DataBase => b"DBase4",
                Self::TileSetData => b"TilesetA",
            }
        }

        /// The ten bytes prepended in place of the stripped Pro header.
        #[must_use]
        pub const fn magic(self) -> &'static [u8; 10] {
            match self {
                Self::GameDat => &[0x00, 0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x4D, 0x55],
                Self::CommonEvent => &[0x00, 0x57, 0x00, 0x00, 0x4F, 0x4C, 0x55, 0x46, 0x43, 0x00],
                Self::DataBase | Self::TileSetData => &[0x00, 0x57, 0x00, 0x00, 0x4F, 0x4C, 0x55, 0x46, 0x4D, 0x00],
            }
        }

        /// This kind's seed indices.
        #[must_use]
        pub const fn seed_indices(self) -> SeedIndices {
            match self {
                Self::GameDat => super::GAME_DAT_SEEDS,
                _ => super::DEFAULT_SEEDS,
            }
        }
    }

    /// The first, xorshift32-driven XOR pass, from offset `0xA`.
    ///
    /// The running value is **signed**, and `rn % 0xF9` on a negative `rn` yields a negative
    /// remainder - which is exactly what the XOR then uses. Reproducing that is the whole point of
    /// the `i32`s here.
    ///
    /// Does nothing to a buffer too short to hold the seeds `seed_indices` names.
    pub fn xor_pass(data: &mut [u8], seed_indices: SeedIndices) {
        let [Some(&first), Some(&second), Some(&third)] = seed_indices.map(|index| data.get(index)) else {
            return;
        };
        let seed = (0xB << 24) | (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);

        let mut rn = XorShift32::new(seed).next() as i32;

        for byte in data.iter_mut().skip(0xA) {
            let v1 = (((rn << 0xF) ^ rn) >> 0x15) ^ (rn << 0xF) ^ rn;
            rn = (v1 << 0x9) ^ v1;
            *byte ^= (rn % 0xF9) as u8;
        }
    }

    /// Whether a buffer carries the ProV3 markers this decryptor requires.
    #[must_use]
    pub const fn is_protected(data: &[u8]) -> bool {
        data.len() >= PRO_SPECIAL_SIZE && data[1] == 0x50 && data[5] >= 0x57
    }

    /// Decrypt in place and report where the real payload starts.
    ///
    /// The caller is expected to drop the first [`PRO_SPECIAL_SIZE`] bytes and prepend
    /// [`FileKind::magic`] - that splice needs an allocator, so it is left outside.
    ///
    /// Returns `None` when the buffer is too short or is not a protected ProV3 file.
    pub fn decrypt(data: &mut [u8], kind: FileKind) -> Option<usize> {
        if !is_protected(data) {
            return None;
        }

        xor_pass(data, kind.seed_indices());
        aes_pass(data, kind)?;

        Some(PRO_SPECIAL_SIZE)
    }

    /// The inverse of [`decrypt`]: the AES pass, then the xorshift32 pass.
    ///
    /// Every byte the key derivation reads - 7, 11, 12, 13, 14 - sits below [`AES_DATA_OFFSET`],
    /// so AES leaves them alone and the same key falls out of the plaintext header. The xorshift
    /// seed likewise comes from bytes below `0xA`, which its own pass never touches.
    ///
    /// Returns `None` when the buffer is too short or is not a protected ProV3 file.
    pub fn encrypt(data: &mut [u8], kind: FileKind) -> Option<usize> {
        if !is_protected(data) {
            return None;
        }

        aes_pass(data, kind)?;
        xor_pass(data, kind.seed_indices());

        Some(PRO_SPECIAL_SIZE)
    }

    /// AES-128-CTR over the body, keyed from the salted SHA-512 of the plaintext header.
    ///
    /// CTR is an XOR stream, so this one function serves both directions.
    fn aes_pass(data: &mut [u8], kind: FileKind) -> Option<()> {
        let aes_size = sha512::pro_v3_aes_size(data[12], data.len());

        let dyn_salt = sha512::calc_dyn_salt(data)?;
        // The password is empty; the salt is all there is.
        let mut salted = [0u8; 4 + 8];
        salted[..4].copy_from_slice(&dyn_salt);
        let static_salt = kind.static_salt();
        salted[4..4 + static_salt.len()].copy_from_slice(static_salt);

        let hex = sha512::digest(&sha512::hash(&salted[..4 + static_salt.len()]));

        let key: [u8; aes::KEY_SIZE] = hex[KEY_START_OFFSET..KEY_START_OFFSET + aes::KEY_SIZE]
            .try_into()
            .ok()?;

        let mut round_key: RoundKey = aes::round_key();
        aes::key_expansion(&mut round_key, &key);
        round_key[aes::KEY_EXP_SIZE..].copy_from_slice(&hex[IV_START_OFFSET..IV_START_OFFSET + aes::IV_SIZE]);

        let end = AES_DATA_OFFSET + aes_size;
        aes::ctr_xcrypt(&mut data[AES_DATA_OFFSET..end], &mut round_key);

        Some(())
    }
}
