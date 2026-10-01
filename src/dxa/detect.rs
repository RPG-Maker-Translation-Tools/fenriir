//! Working out which key an archive needs.
//!
//! Wolf games mostly ship with one of a handful of keys baked into the editor, and the archive
//! header usually says which: [`Head::crypt_version`](super::header::Head::crypt_version) matches
//! a row of [`KNOWN_KEYS`] exactly. Wolf 2.x archives carry no version at all, so those are found
//! by trying each key and seeing which one produces a header that parses.
//!
//! UberWolf does that trial by spawning a subprocess per candidate and reading its exit code,
//! because a wrong key makes DxLib walk off the end of a buffer and crash. Decoding is
//! bounds-checked here, so a wrong key is just an `Err` and the whole thing is an ordinary loop.
//!
//! Wolf Pro is the exception: its archives (crypt version >= 1000, or 0xC8) use a key derived
//! per game from a carrier file in the data folder, so there is nothing to guess. Detection
//! reports [`Detected::NeedsProKey`] and leaves recovering it to
//! [`dxarckey`](crate::crypt::dxarckey).

use crate::{
    dxa::{Archive, header::Head},
    error::DxaError,
};
use alloc::vec::Vec;

pub use crate::dxa::header::Generation;

/// File extensions Wolf ships archives under.
pub const ARCHIVE_EXTENSIONS: [&str; 8] = ["wolf", "data", "pak", "bin", "assets", "content", "res", "resource"];

/// The lowest crypt version that means "Wolf Pro".
pub const PRO_CRYPT_VERSION: u16 = 1000;
/// Wolf Pro's ChaCha20 variant, which is numbered below the Pro range but behaves like it.
pub const CC2_PRO_VERSION: u16 = 0xC8;

/// One of the keys built into the Wolf RPG editor, or into a game known to use its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KnownKey {
    /// What UberWolf calls this key.
    pub name: &'static str,
    /// The crypt version whose archives use it, or `0` when the format carries no version.
    pub crypt_version: u16,
    /// The archive generation it applies to.
    pub generation: Generation,
    /// The key string, including whatever terminator the original table carried.
    pub key: &'static [u8],
}

/// Every key UberWolf ships, in its order.
///
/// Generated from `WolfDec.cpp`'s `DEFAULT_CRYPT_MODES`.
pub static KNOWN_KEYS: [KnownKey; 11] = [
    KnownKey {
        name: "Wolf RPG v2.01",
        crypt_version: 0x0000,
        generation: Generation::V5,
        key: &[0x0F, 0x53, 0xE1, 0x3E, 0x04, 0x37, 0x12, 0x17, 0x60, 0x0F, 0x53, 0xE1],
    },
    KnownKey {
        name: "Wolf RPG v2.10",
        crypt_version: 0x0000,
        generation: Generation::V5,
        key: &[0x4C, 0xD9, 0x2A, 0xB7, 0x28, 0x9B, 0xAC, 0x07, 0x3E, 0x77, 0xEC, 0x4C],
    },
    KnownKey {
        name: "Wolf RPG v2.20",
        crypt_version: 0x0000,
        generation: Generation::V6,
        key: &[0x38, 0x50, 0x40, 0x28, 0x72, 0x4F, 0x21, 0x70, 0x3B, 0x73, 0x35, 0x38],
    },
    KnownKey {
        name: "Wolf RPG v2.25-2.29",
        crypt_version: 0x0000,
        generation: Generation::V8,
        key: &[
            0x57, 0x4C, 0x46, 0x52, 0x50, 0x72, 0x4F, 0x21, 0x70, 0x28, 0x3B, 0x73, 0x35, 0x28, 0x28, 0x38, 0x50, 0x40,
            0x28, 0x28, 0x55, 0x46, 0x57, 0x6C, 0x75, 0x24, 0x23, 0x35, 0x28, 0x3D, 0x00,
        ], // key string, NUL appended as the C++ ctor does
    },
    KnownKey {
        name: "Wolf RPG v3.00",
        crypt_version: 0x012C,
        generation: Generation::V8,
        key: &[
            0x0F, 0x53, 0xE1, 0x3E, 0x8E, 0xB5, 0x41, 0x91, 0x52, 0x16, 0x55, 0xAE, 0x34, 0xC9, 0x8F, 0x79, 0x59, 0x2F,
            0x59, 0x6B, 0x95, 0x19, 0x9B, 0x1B, 0x35, 0x9A, 0x2F, 0xDE, 0xC9, 0x7C, 0x12, 0x96, 0xC3, 0x14, 0xB5, 0x0F,
            0x53, 0xE1, 0x3E, 0x8E, 0x00,
        ],
    },
    KnownKey {
        name: "Wolf RPG v3.14",
        crypt_version: 0x013A,
        generation: Generation::V8,
        key: &[
            0x31, 0xF9, 0x01, 0x36, 0xA3, 0xE3, 0x8D, 0x3C, 0x7B, 0xC3, 0x7D, 0x25, 0xAD, 0x63, 0x28, 0x19, 0x1B, 0xF7,
            0x8E, 0x6C, 0xC4, 0xE5, 0xE2, 0x76, 0x82, 0xEA, 0x4F, 0xED, 0x61, 0xDA, 0xE0, 0x44, 0x5B, 0xB6, 0x46, 0x3B,
            0x06, 0xD5, 0xCE, 0xB6, 0x78, 0x58, 0xD0, 0x7C, 0x82, 0x00,
        ],
    },
    KnownKey {
        name: "Wolf RPG v3.31",
        crypt_version: 0x014B,
        generation: Generation::V8,
        key: &[
            0xCA, 0x08, 0x4C, 0x5D, 0x17, 0x0D, 0xDA, 0xA1, 0xD7, 0x27, 0xC8, 0x41, 0x54, 0x38, 0x82, 0x32, 0x54, 0xB7,
            0xF9, 0x46, 0x8E, 0x13, 0x6B, 0xCA, 0xD0, 0x5C, 0x95, 0x95, 0xE2, 0xDC, 0x03, 0x53, 0x60, 0x9B, 0x4A, 0x38,
            0x17, 0xF3, 0x69, 0x59, 0xA4, 0xC7, 0x9A, 0x43, 0x63, 0xE6, 0x54, 0xAF, 0xDB, 0xBB, 0x43, 0x58, 0x00,
        ],
    },
    KnownKey {
        name: "Wolf RPG v3.50",
        crypt_version: 0x015E,
        generation: Generation::V8,
        key: &[
            0xD2, 0x84, 0xCE, 0x28, 0xCE, 0x88, 0x82, 0xE4, 0x2A, 0x18, 0x2E, 0x4C, 0x06, 0xB4, 0xEA, 0x84, 0x06, 0xB8,
            0xC6, 0x88, 0x5A, 0xA0, 0x9E, 0x7C, 0x56, 0x40, 0xBA, 0x34, 0x52, 0xCC, 0xC6, 0x7C, 0x2E, 0x14, 0x12, 0x68,
            0xFE, 0x5C, 0x76, 0x94, 0x86, 0x78, 0x8E, 0x4C, 0xBE, 0x88, 0x66, 0x9C, 0x1E, 0xE0, 0x8E, 0x6C, 0x00,
        ],
    },
    KnownKey {
        name: "Wolf RPG ChaCha2 v1",
        crypt_version: 0x0064,
        generation: Generation::V8,
        key: &[
            0xC9, 0x82, 0xF8, 0xB4, 0x2C, 0x93, 0x9E, 0x83, 0x0E, 0xBC, 0xBC, 0x92, 0x68, 0x8D, 0x59, 0xA1, 0x4A, 0x9E,
            0x7F, 0xB0, 0xAC, 0xAF, 0x1D, 0x8F, 0x8E, 0xB8, 0x3B, 0x9E, 0xE8, 0x89, 0xD9, 0xAD, 0xFF, 0xBC, 0x2D, 0xAB,
            0x9D, 0x8B, 0x0F, 0xB4, 0xBB, 0x9A, 0x69, 0x85, 0x00,
        ],
    },
    KnownKey {
        name: "One Way Heroics",
        crypt_version: 0x0000,
        generation: Generation::V8,
        key: &[
            0x6E, 0x47, 0x75, 0x69, 0x39, 0x28, 0x27, 0x26, 0x31, 0x3D, 0x40, 0x33, 0x23, 0x61, 0x00,
        ], // key string, NUL appended as the C++ ctor does
    },
    KnownKey {
        name: "One Way Heroics Plus",
        crypt_version: 0x0000,
        generation: Generation::V8,
        key: &[
            0x50, 0x68, 0x3D, 0x58, 0x33, 0x5E, 0x5D, 0x6F, 0x32, 0x41, 0x28, 0x2C, 0x31, 0x3D, 0x40, 0x33, 0x23, 0x61,
            0x00,
        ], // key string, NUL appended as the C++ ctor does
    },
];

/// What [`detect`] concluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Detected<'k> {
    /// The archive's key is one of the built-in ones.
    Known(&'static KnownKey),
    /// One of the caller's own candidate keys opened it.
    Custom(&'k [u8]),
    /// The archive is Wolf Pro; its key has to be derived from the game's carrier file.
    NeedsProKey {
        /// The crypt version the header declared.
        crypt_version: u16,
    },
}

impl Detected<'_> {
    /// The key bytes this resolved to, or `None` for a Pro archive.
    #[must_use]
    pub const fn key(&self) -> Option<&[u8]> {
        match self {
            Self::Known(known) => Some(known.key),
            Self::Custom(key) => Some(key),
            Self::NeedsProKey { .. } => None,
        }
    }
}

/// The crypt version an archive declares, without needing a key.
///
/// v8 stores its header in the clear, which is the whole reason this works.
///
/// # Errors
///
/// [`DxaError::BadMagic`], [`DxaError::UnsupportedVersion`] or [`DxaError::Truncated`], as
/// [`Head::parse`].
pub fn crypt_version(data: &[u8]) -> Result<u16, DxaError> {
    Ok(Head::parse(data)?.crypt_version())
}

/// The built-in key for a crypt version, if the table has one.
///
/// Only meaningful for non-zero versions: every `0` row is a different Wolf 2.x key, and telling
/// them apart takes [`detect`].
#[must_use]
pub fn key_for(crypt_version: u16) -> Option<&'static KnownKey> {
    if crypt_version == 0 {
        return None;
    }
    KNOWN_KEYS.iter().find(|k| k.crypt_version == crypt_version)
}

/// Work out which key `data` needs.
///
/// `extra` is tried first, so a caller-supplied key wins over a built-in one and a Pro key passed
/// there opens a Pro archive. Otherwise a Pro crypt version is reported at once; then the declared
/// crypt version is matched against the table; and a version of `0` - Wolf 2.x - is resolved by
/// trying every built-in key and keeping whichever opens the archive. An archive too small for
/// DxLib to read (see [`Archive::open`]) opens, empty, under any key.
///
/// v1-v6 archives XOR their header with the archive key from byte 0 (see
/// [`Head::parse`](super::header::Head::parse)), so `data` never starts with a plaintext `DX` for
/// them - reading `crypt_version` off the raw bytes only ever works for v8. That must not be
/// treated as fatal: every candidate below still needs a chance to decrypt the header itself
/// (which is exactly what [`Archive::open`] already does via `parse_head`) before giving up.
///
/// # Errors
///
/// [`DxaError::Undecryptable`] when no candidate works.
pub fn detect<'k>(data: &[u8], extra: &'k [&'k [u8]]) -> Result<Detected<'k>, DxaError> {
    Ok(trial(data, extra)?.0)
}

/// [`detect`], handing over the archive too when finding its key meant opening it.
pub(crate) fn trial<'a, 'k>(
    data: &'a [u8],
    extra: &'k [&'k [u8]],
) -> Result<(Detected<'k>, Option<Archive<'a>>), DxaError> {
    for key in extra {
        if let Ok(archive) = Archive::open(data, key) {
            return Ok((Detected::Custom(key), Some(archive)));
        }
    }

    let declared = crypt_version(data).ok();
    if let Some(crypt_version) = declared
        && (crypt_version >= PRO_CRYPT_VERSION || crypt_version == CC2_PRO_VERSION)
    {
        return Ok((Detected::NeedsProKey { crypt_version }, None));
    }

    if let Some(known) = declared.and_then(key_for) {
        return Ok((Detected::Known(known), None));
    }

    // Every generation can be trialled: `Archive::open` decrypts a v1-v6 header with the
    // candidate before checking its magic, rather than requiring one in the clear up front.
    for known in &KNOWN_KEYS {
        if let Ok(archive) = Archive::open(data, known.key) {
            return Ok((Detected::Known(known), Some(archive)));
        }
    }

    Err(DxaError::Undecryptable {
        what: "no known key opens this archive",
    })
}

/// Open an archive, working out the key first.
///
/// Returns the archive alongside what [`detect`] settled on, so the caller can tell which key was
/// used - useful when the answer identifies the game's Wolf version.
///
/// # Errors
///
/// As [`detect`], plus anything [`Archive::open`] reports. A Wolf Pro archive whose key is not in
/// `extra` is an [`DxaError::Undecryptable`] here; derive its key first.
pub fn open<'a, 'k>(data: &'a [u8], extra: &'k [&'k [u8]]) -> Result<(Archive<'a>, Detected<'k>), DxaError> {
    let (detected, archive) = trial(data, extra)?;
    let archive = match archive {
        Some(archive) => archive,
        None => {
            let key = detected.key().ok_or(DxaError::Undecryptable {
                what: "Wolf Pro archive: derive its key with crypt::dxarckey first",
            })?;
            Archive::open(data, key)?
        }
    };

    Ok((archive, detected))
}

/// [`open`] for an archive that keeps its bytes. A whole-file cipher is undone in the buffer
/// itself where the key is known from the header, so nothing is copied.
///
/// # Errors
///
/// As [`open`].
pub fn open_owned<'k>(data: Vec<u8>, extra: &'k [&'k [u8]]) -> Result<(Archive<'static>, Detected<'k>), DxaError> {
    let (detected, opened) = trial(&data, extra)?;
    if let Some(archive) = opened {
        return Ok((archive.detach().attach(data), detected));
    }

    let key = detected.key().ok_or(DxaError::Undecryptable {
        what: "Wolf Pro archive: derive its key with crypt::dxarckey first",
    })?;
    Ok((Archive::open_owned(data, key)?, detected))
}
