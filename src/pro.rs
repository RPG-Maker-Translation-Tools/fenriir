//! Open Wolf Pro archives with the key from a carrier file such as `Game.wolf`.
//! Use [`dxarc_key`] and pass [`ArchiveKey::key_buffer`] to the archive reader.
//!
//! For the separate editor password, use [`protection_key`] on v1 or v2 `Game.dat`.
//! Version 3.5 stores only a hash. Use [`find_k_in_file`] to check a candidate.
//!
//! ```no_run
//! use fenriir::{dxa::Archive, pro};
//!
//! let mut carrier = std::fs::read("Game.wolf")?;
//! let key = pro::dxarc_key(&mut carrier)?;
//! let data = std::fs::read("BasicData.wolf")?;
//! let archive = Archive::open(&data, &key.key_buffer())?;
//! println!("{} files", archive.entries().len());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    crypt::{
        KeyBuf,
        customrng::RngData,
        datadecrypt::{self, SeedIndices},
        dxarckey, protkey, sha512,
    },
    error::ProError,
    rng::MsvcRand,
    rpg::coder::{FileType, is_legacy_lookalike},
};
use alloc::{boxed::Box, vec::Vec};

/// The base names Wolf Pro hides its archive key in, in the data folder.
///
/// Any of them, under any of the archive extensions, means the game is a Pro one. These same
/// names are the ones an extractor must *not* try to unpack.
pub const CARRIER_NAMES: [&str; 5] = ["Game", "List", "Data2", "GameFile", "BasicData2"];

/// Which generation of Wolf Pro a file belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProVersion {
    /// The original, with the archive key sampled straight out of the carrier.
    V1,
    /// The AES-based generation.
    V2,
    /// The ChaCha20 generation, whose archive key comes from the carrier's size alone.
    Cc2,
    /// Wolf 3.5, whose protection key is stored only as a hash.
    V35,
}

/// A recovered archive key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveKey {
    /// Which scheme produced it.
    pub version: ProVersion,
    /// The crypt version the archives will declare.
    pub crypt_version: u16,
    /// The key string.
    pub key: KeyBuf,
    /// The four extra bytes Pro v2 appends after the key's NUL, when there are any.
    pub pro_key: Option<[u8; 4]>,
}

impl ArchiveKey {
    /// The key as [`Archive::open`](crate::dxa::Archive::open) takes it: the key string, then -
    /// when there are Pro bytes - a NUL and those four bytes, which is the buffer DxLib is handed.
    #[must_use]
    pub fn key_buffer(&self) -> Vec<u8> {
        let key = self.key.as_slice();
        let mut out = Vec::with_capacity(key.len() + 5);
        out.extend_from_slice(key);
        if let Some(pro_key) = self.pro_key {
            out.push(0);
            out.extend_from_slice(&pro_key);
        }
        out
    }
}

/// Shortest a Pro v1 carrier can be and still hold a key.
const V1_MIN_CARRIER_SIZE: usize = 0x5CB8;
/// Offsets the v1 sampling uses.
const V1_SEED_OFFSET: usize = 4;
const V1_KEY_LEN_OFFSET: usize = 19;
const V1_KEY_START_OFFSET: usize = 30;
const V1_STEP_DIVISOR: u32 = 0x58B1;
const V1_XOR_START: usize = 20;

/// Recover a game's archive key from its carrier file.
///
/// `carrier` is one of the [`CARRIER_NAMES`] files, and is **decrypted in place** by the v2 path.
/// Which scheme applies is read off its first byte: `0xA0` is v1, `0xF1` is the ChaCha20 variant,
/// and anything else is v2.
///
/// # Errors
///
/// [`ProError::CarrierTooSmall`] when the file is shorter than its scheme needs, and
/// [`ProError::KeyRecoveryFailed`] when the derivation runs off the end of it.
pub fn dxarc_key(carrier: &mut [u8]) -> Result<ArchiveKey, ProError> {
    let first = *carrier.first().ok_or(ProError::CarrierTooSmall)?;

    match first {
        0xA0 => {
            let key = dxarc_key_v1(carrier)?;
            Ok(ArchiveKey {
                version: ProVersion::V1,
                crypt_version: 1000,
                key,
                pro_key: None,
            })
        }
        0xF1 => {
            if carrier.len() < dxarckey::v2::HEADER_SIZE {
                return Err(ProError::CarrierTooSmall);
            }
            let len = u32::try_from(carrier.len()).map_err(|_| ProError::KeyRecoveryFailed)?;
            let key = dxarckey::cc2::calc_key(len);
            Ok(ArchiveKey {
                version: ProVersion::Cc2,
                crypt_version: 0xC8,
                key,
                pro_key: None,
            })
        }
        _ => {
            let mut rd = Box::new(RngData::new());
            let buf = dxarckey::v2::calc_key(carrier, &mut rd).ok_or(ProError::KeyRecoveryFailed)?;
            let split = dxarckey::ProKey::split(&buf);

            Ok(ArchiveKey {
                version: ProVersion::V2,
                crypt_version: 1010,
                key: split.key,
                pro_key: split.pro_key,
            })
        }
    }
}

/// Pro v1: XOR the carrier from offset 20, then sample the key at a fixed stride.
///
/// The stride is `0x58B1 / key_len`, which the C++ computes without checking for a zero length -
/// and without checking that the sampling stays inside the file. Both are errors here.
fn dxarc_key_v1(carrier: &mut [u8]) -> Result<KeyBuf, ProError> {
    if carrier.len() < V1_MIN_CARRIER_SIZE {
        return Err(ProError::CarrierTooSmall);
    }

    let mut rng = MsvcRand::new(u32::from(carrier[V1_SEED_OFFSET]));
    for byte in carrier.iter_mut().skip(V1_XOR_START) {
        *byte ^= rng.next_shr12();
    }

    let key_len = usize::from(carrier[V1_KEY_LEN_OFFSET]);
    if key_len == 0 {
        return Err(ProError::KeyRecoveryFailed);
    }

    let steps = (V1_STEP_DIVISOR / key_len as u32) as usize;

    let mut key = KeyBuf::new();
    let mut at = V1_KEY_START_OFFSET;
    for _ in 0..key_len {
        key.push(*carrier.get(at).ok_or(ProError::KeyRecoveryFailed)?);
        at += steps;
    }

    Ok(key)
}

/// The seed the v1 protection key is XORed against.
const PROT_KEY_SEED: u32 = 0x5D9_3EBF;
/// Where the v1 protection key's length sits in the decrypted file.
const PROT_KEY_LEN_OFFSET: usize = 0xF;
/// Where the key itself starts.
const PROT_KEY_OFFSET: usize = 0x13;

/// The ten bytes that replace a v1 file's stripped header.
pub const DEC_START: [u8; 10] = [0x00, 0x57, 0x00, 0x00, 0x4F, 0x4C, 0x55, 0x46, 0x4D, 0x00];

/// Recover a game's protection key from its `BasicData/Game.dat`.
///
/// `game_dat` is decrypted in place. Which scheme applies is read off bytes 1 and 5.
///
/// # Errors
///
/// [`ProError::NotRecoverable`] for Wolf 3.5, which stores only a hash of its key - see [`find_k`]
/// to check a candidate key against it instead - and [`ProError::KeyRecoveryFailed`] when the
/// recovery finds nothing.
pub fn protection_key(game_dat: &mut [u8]) -> Result<(ProVersion, Vec<u8>), ProError> {
    if game_dat.len() > 5 && game_dat[1] == 0x50 && !is_legacy_lookalike(game_dat, FileType::GameDat) {
        // 0x55 and 0x56 are both Wolf 3.3, as `Decoded::load` reads them.
        if matches!(game_dat[5], 0x55 | 0x56) {
            let mut rd = Box::new(RngData::new());
            let key = protkey::calc_key(game_dat, &mut rd).ok_or(ProError::KeyRecoveryFailed)?;
            return Ok((ProVersion::V2, key.as_slice().to_vec()));
        }
        if game_dat[5] >= 0x57 {
            return Err(ProError::NotRecoverable);
        }
    }

    protection_key_v1(game_dat).map(|key| (ProVersion::V1, key))
}

/// The length of the key a decrypted v1 `Game.dat` embeds, once it is known to fit in the file.
fn embedded_key_len(game_dat: &[u8]) -> Result<usize, ProError> {
    let key_len = game_dat
        .get(PROT_KEY_LEN_OFFSET..PROT_KEY_LEN_OFFSET + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
        .ok_or(ProError::KeyRecoveryFailed)?;

    if key_len.saturating_add(PROT_KEY_OFFSET) >= game_dat.len() {
        return Err(ProError::KeyRecoveryFailed);
    }
    Ok(key_len)
}

/// Pro v1: undo the Wolf 2.0 obfuscation, then XOR the key against a fixed `rand()` stream.
fn protection_key_v1(game_dat: &mut [u8]) -> Result<Vec<u8>, ProError> {
    decrypt_in_place(game_dat, datadecrypt::GAME_DAT_SEEDS).ok_or(ProError::KeyRecoveryFailed)?;

    let key_len = embedded_key_len(game_dat)?;

    let mut rng = MsvcRand::new(PROT_KEY_SEED);
    Ok((0..key_len)
        .map(|i| game_dat[PROT_KEY_OFFSET + i] ^ rng.next_u8())
        .collect())
}

/// The range [`find_k`] searches: `0x20..=0x5F`, which is six bits offset by a space.
///
/// Every one of the 28 `K` bytes observed so far - seven quads, across five distinct dyn salts -
/// lands inside it, the largest being `0x5E`. Were `K` drawn from printable ASCII at large that
/// would happen with probability `(64/95)^28`, about 1.6e-5, so the editor is taking six bits and
/// adding `0x20` - uuencode's mapping, making `K` a 24-bit payload rather than four free bytes.
///
/// That shrinks the search from `95^4` to `64^4`, a little under five times fewer hashes. If a
/// file whose key is known ever fails to yield a `K`, this range is the first thing to widen back
/// to `0x20..=0x7E`.
const K_BYTE_RANGE: core::ops::RangeInclusive<u8> = 0x20..=0x5F;

/// Parse a 128-byte lowercase hex digest back into its eight state words.
fn parse_digest(hex: &[u8; sha512::DIGEST_LEN]) -> Option<[u64; 8]> {
    let mut words = [0u64; 8];
    for (word, chunk) in words.iter_mut().zip(hex.as_chunks::<16>().0) {
        let mut value = 0u64;
        for &byte in chunk {
            let nibble = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => return None,
            };
            value = (value << 4) | u64::from(nibble);
        }
        *word = value;
    }
    Some(words)
}

/// Brute-force Wolf 3.5's missing `K` for one file, given a key already believed correct.
///
/// The hash Wolf 3.5 stores (see the [`v3_5`](datadecrypt::v3_5) module docs) is
/// `SHA-512(key ‖ K ‖ static_salt)`. `key` and `static_salt` are both known, which leaves `K` as
/// the only unknown - and it is only four bytes, each of them six bits wide (`0x20..=0x5F`), so
/// exhausting its range - about 16.8 million hashes - either finds it or shows `key` is wrong.
///
/// Every file sharing a [`sha512::calc_dyn_salt`] value shares its `K`, so this only has to run
/// once per distinct salt in a project - not once per file.
#[must_use]
pub fn find_k(stored_hash: &[u8; sha512::DIGEST_LEN], key: &[u8], static_salt: &[u8]) -> Option<[u8; 4]> {
    let target = parse_digest(stored_hash)?;
    let mut msg = Vec::with_capacity(key.len() + 4 + static_salt.len());
    msg.extend_from_slice(key);
    msg.extend_from_slice(&[0; 4]);
    let k_at = key.len();
    msg.extend_from_slice(static_salt);

    for a in K_BYTE_RANGE {
        msg[k_at] = a;
        for b in K_BYTE_RANGE {
            msg[k_at + 1] = b;
            for c in K_BYTE_RANGE {
                msg[k_at + 2] = c;
                for d in K_BYTE_RANGE {
                    msg[k_at + 3] = d;
                    if sha512::hash(&msg) == target {
                        return Some([a, b, c, d]);
                    }
                }
            }
        }
    }
    None
}

/// As [`find_k`], but reads the stored hash and picks the static salt straight out of a file.
///
/// The file must already have been through [`datadecrypt::v3_5::decrypt`]; its 143-byte header is
/// still in place, which is where both live.
#[must_use]
pub fn find_k_in_file(decrypted: &[u8], kind: datadecrypt::v3_5::FileKind, key: &[u8]) -> Option<[u8; 4]> {
    let hash: &[u8; sha512::DIGEST_LEN] = decrypted.get(15..15 + sha512::DIGEST_LEN)?.try_into().ok()?;
    find_k(hash, key, kind.static_salt())
}

/// Whether a recovered protection key looks like one.
///
/// Wolf only allows alphanumeric passwords, so anything else means the recovery went wrong. Wolf
/// 3.5's placeholder never passes this, which is the point.
#[must_use]
pub fn validate_protection_key(key: &[u8]) -> bool {
    !key.is_empty() && key.iter().all(u8::is_ascii_alphanumeric)
}

/// The Wolf 2.0 obfuscation, keyed off three bytes of the file itself.
///
/// Unlike the data-file path in [`coder`](crate::rpg::coder), this reads its seeds from absolute
/// positions in the whole file and decrypts everything, header included.
///
/// `None` when the file is too short to hold the seed bytes, in which case it's left untouched.
fn decrypt_in_place(data: &mut [u8], seed_indices: SeedIndices) -> Option<()> {
    let seeds = [
        *data.get(seed_indices[0])?,
        *data.get(seed_indices[1])?,
        *data.get(seed_indices[2])?,
    ];
    datadecrypt::v2_0::decrypt(data, seeds);
    Some(())
}

pub mod unprotect {
    //! Remove protection from copies of Pro data files. For v1, pass the seed from
    //! [`v1_dat`] to [`v1_project`] for a matching project. For 3.5 use [`v35_dat`]
    //! and [`v35_project`].
    //!
    //! ```no_run
    //! use fenriir::pro::unprotect::{self, Kind};
    //!
    //! let mut bytes = std::fs::read("CommonEvent.dat")?;
    //! let (plain, _) = unprotect::v1_dat(&mut bytes, Kind::CommonEvent)?;
    //! std::fs::write("CommonEvent-plain.dat", plain)?;
    //! # Ok::<(), Box<dyn std::error::Error>>(())
    //! ```

    use super::{
        DEC_START, MsvcRand, PROT_KEY_OFFSET, ProError, SeedIndices, Vec, datadecrypt, decrypt_in_place,
        embedded_key_len,
    };

    /// The files Wolf Pro protects.
    pub const PROTECTED_FILES: [&str; 6] = [
        "Game.dat",
        "CommonEvent.dat",
        "DataBase.dat",
        "SysDatabase.dat",
        "CDatabase.dat",
        "TileSetData.dat",
    ];

    /// Which of the protected files is being unprotected, since three of them need a fixup.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Kind {
        /// `Game.dat`, which needs two bytes swapped and its size field rewritten.
        GameDat,
        /// `CommonEvent.dat`, which needs one byte of its magic put back.
        CommonEvent,
        /// Everything else.
        Other,
    }

    impl Kind {
        /// Which seed indices this kind's obfuscation uses.
        #[must_use]
        pub const fn seed_indices(self) -> SeedIndices {
            match self {
                Self::GameDat => datadecrypt::GAME_DAT_SEEDS,
                _ => datadecrypt::DEFAULT_SEEDS,
            }
        }
    }

    /// Pro v1: strip the protection header off a data file.
    ///
    /// Decrypts in place, drops everything up to and including the embedded key, and puts the
    /// file's real magic back in its place.
    ///
    /// Returns the unprotected file and the seed its paired `.project` needs - which is a
    /// **sign-extended** byte, so it is an `i32` widened to `u32`, not a plain byte.
    ///
    /// # Errors
    ///
    /// [`ProError::KeyRecoveryFailed`] when the embedded key length is out of range.
    pub fn v1_dat(data: &mut [u8], kind: Kind) -> Result<(Vec<u8>, u32), ProError> {
        decrypt_in_place(data, kind.seed_indices()).ok_or(ProError::KeyRecoveryFailed)?;

        // Sign-extended on purpose: the C++ casts through int8_t before widening.
        let project_seed = i32::from(*data.get(PROT_KEY_OFFSET).ok_or(ProError::KeyRecoveryFailed)? as i8) as u32;

        let key_len = embedded_key_len(data)?;

        let old_size = data.len() as u32;

        let mut out = Vec::with_capacity(DEC_START.len() + data.len() - PROT_KEY_OFFSET - key_len);
        out.extend_from_slice(&DEC_START);
        out.extend_from_slice(&data[PROT_KEY_OFFSET + key_len..]);

        match kind {
            Kind::GameDat => {
                out.swap(6, 9);
                game_dat_update_size(&mut out, old_size)?;
            }
            Kind::CommonEvent => out[8] = 0x43,
            Kind::Other => {}
        }

        Ok((out, project_seed))
    }

    /// Pro v1: undo a `.project` file's XOR, given the seed its `.dat` yielded.
    pub fn v1_project(data: &mut [u8], seed: u32) {
        MsvcRand::new(seed).xor(data);
    }

    /// Wolf 3.5: undo a `.project` file's XOR, which always uses seed zero.
    pub fn v35_project(data: &mut [u8]) {
        v1_project(data, 0);
    }

    /// Rewrite the size field a `Game.dat` carries, after its length has changed.
    ///
    /// The field has no fixed position: the header is a run of length-prefixed fields, and the one
    /// to rewrite is found by walking them until one holds the file's *previous* length minus one.
    ///
    /// # Errors
    ///
    /// [`ProError::KeyRecoveryFailed`] if the walk runs off the end without finding it.
    pub fn game_dat_update_size(bytes: &mut [u8], old_size: u32) -> Result<(), ProError> {
        let read = |bytes: &[u8], at: usize| -> Result<u32, ProError> {
            bytes
                .get(at..)
                .and_then(|rest| rest.first_chunk())
                .map(|word| u32::from_le_bytes(*word))
                .ok_or(ProError::KeyRecoveryFailed)
        };
        // Past the length-prefixed field at `at`. Checked: a wrapped offset would walk forever.
        let skip = |bytes: &[u8], at: usize| -> Result<usize, ProError> {
            at.checked_add(read(bytes, at)? as usize)
                .and_then(|at| at.checked_add(4))
                .ok_or(ProError::KeyRecoveryFailed)
        };

        // Bytes, then a bare DWORD, then Title, Number, Decrypt Key and Font.
        let mut at = skip(bytes, DEC_START.len())?.saturating_add(4);
        for _ in 0..4 {
            at = skip(bytes, at)?;
        }

        let stored_size = old_size.checked_sub(1).ok_or(ProError::KeyRecoveryFailed)?;
        while read(bytes, at)? != stored_size {
            at = skip(bytes, at)?;
        }

        let new_size = bytes.len() as u32 - 1;
        bytes[at..at + 4].copy_from_slice(&new_size.to_le_bytes());
        Ok(())
    }

    /// Wolf 3.5: undo a protected `BasicData` file's encryption.
    ///
    /// Returns the unprotected file, with its real magic put back in place of the 143-byte header
    /// and hash Pro replaced it with.
    ///
    /// `CommonEvent.dat` and the databases carry a second layer inside their own descriptions,
    /// which this does not touch: it needs the file parsed, not just decrypted. Parse the result
    /// and call [`crate::rpg::common_events::CommonEvents::fix_pro35_descriptions`] or
    /// [`crate::rpg::database::Database::fix_pro35_descriptions`], then dump it back.
    ///
    /// # Errors
    ///
    /// [`ProError::NotProtected`] when the file carries no ProV3 markers.
    pub fn v35_dat(data: &mut [u8], kind: datadecrypt::v3_5::FileKind) -> Result<Vec<u8>, ProError> {
        let strip = datadecrypt::v3_5::decrypt(data, kind).ok_or(ProError::NotProtected)?;

        let magic = kind.magic();
        let mut out = Vec::with_capacity(magic.len() + data.len() - strip);
        out.extend_from_slice(magic);
        out.extend_from_slice(&data[strip..]);
        Ok(out)
    }
}
