//! Handle failures from archives ([`DxaError`]), data and saves ([`WolfError`]),
//! Pro keys ([`ProError`]) and assets ([`WolfxError`]). Match a variant when
//! the caller can act on it and propagate other errors with `?`.
//!
//! ```
//! use fenriir::{error::WolfError, rpg::coder::Cursor};
//!
//! let mut cursor = Cursor::new(&[1, 2], true);
//! assert!(matches!(cursor.u32(), Err(WolfError::Truncated { .. })));
//! ```

use core::fmt;

/// Something went wrong reading a DXA archive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DxaError {
    /// The buffer ended before a structure this format requires.
    Truncated {
        /// What was being read.
        what: &'static str,
    },
    /// A structure was present but self-inconsistent - a length past the end of its parent, a
    /// back-reference before the start of the output, a table pointing outside the file.
    Corrupt {
        /// What was wrong.
        what: &'static str,
    },
    /// The file does not begin with `DX`.
    BadMagic,
    /// The archive's format version is outside the range this crate reads.
    UnsupportedVersion {
        /// The version the header declared.
        version: u16,
    },
    /// What was asked to be written cannot be: a path that runs through a file, a setting the
    /// format has no room for.
    Invalid {
        /// What was wrong.
        what: &'static str,
    },
    /// The key was wrong, or the archive uses a crypt scheme this crate does not implement.
    ///
    /// Distinguishing "wrong key" from "corrupt file" is not generally possible: a wrong key
    /// simply produces garbage that fails to parse. This is what trial decoding keys off.
    Undecryptable {
        /// What could not be decrypted.
        what: &'static str,
    },
}

impl fmt::Display for DxaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { what } => write!(f, "truncated: ran out of input reading {what}"),
            Self::Corrupt { what } => write!(f, "corrupt: {what}"),
            Self::BadMagic => f.write_str("not a DXA archive: bad magic"),
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported DXA version {version:#06x}")
            }
            Self::Invalid { what } => write!(f, "invalid: {what}"),
            Self::Undecryptable { what } => write!(f, "cannot decrypt: {what}"),
        }
    }
}

impl core::error::Error for DxaError {}

/// Something went wrong reading a Wolf data file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WolfError {
    /// The buffer ended before a structure the format requires.
    Truncated {
        /// What was being read.
        what: &'static str,
    },
    /// A structure was present but wrong - a terminator that is not the expected byte, a count
    /// that does not match what followed it.
    Malformed {
        /// What was wrong.
        what: &'static str,
        /// Where in the decoded file it was found.
        offset: u32,
    },
    /// The file does not start with the magic its kind requires.
    BadMagic,
    /// A decryption or decompression step rejected the file.
    Decrypt {
        /// Which step failed.
        what: &'static str,
    },
    /// The file parsed, but did not consume all of its input.
    TrailingBytes {
        /// How many bytes were left.
        remaining: u32,
    },
    /// A value that cannot be written as it stands: the file would not read back.
    Invalid {
        /// What was wrong.
        what: &'static str,
    },
}

impl WolfError {
    /// [`WolfError::Invalid`] unless `holds`.
    pub(crate) const fn require(holds: bool, what: &'static str) -> Result<(), Self> {
        if holds { Ok(()) } else { Err(Self::Invalid { what }) }
    }
}

impl fmt::Display for WolfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { what } => write!(f, "truncated: ran out of input reading {what}"),
            Self::Malformed { what, offset } => {
                write!(f, "malformed {what} at offset {offset}")
            }
            Self::BadMagic => f.write_str("bad magic"),
            Self::Decrypt { what } => write!(f, "cannot decode: {what}"),
            Self::TrailingBytes { remaining } => {
                write!(f, "{remaining} bytes left over after parsing")
            }
            Self::Invalid { what } => write!(f, "invalid model: {what}"),
        }
    }
}

impl core::error::Error for WolfError {}

/// Something went wrong cracking a `.wolfx` file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WolfxError {
    /// The file does not start with `WOLFX`, or is too short to hold a header.
    NotWolfx,
    /// The payload offset the key implies lies past the end of the file.
    TooShort,
    /// The parameters produced a payload whose check bytes do not match.
    ///
    /// Which is also how a wrong guess looks, so this is what the search keys off.
    ChecksumMismatch,
    /// Nothing in the dictionary decrypted the file.
    NoKey,
}

impl fmt::Display for WolfxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotWolfx => f.write_str("not a .wolfx file"),
            Self::TooShort => f.write_str(".wolfx file is shorter than its own payload offset"),
            Self::ChecksumMismatch => f.write_str(".wolfx checksum mismatch"),
            Self::NoKey => f.write_str("no key in the dictionary decrypts this .wolfx file"),
        }
    }
}

impl core::error::Error for WolfxError {}

/// Something went wrong recovering a Wolf Pro key or removing its protection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProError {
    /// The carrier file is shorter than the scheme it declares needs.
    CarrierTooSmall,
    /// The derivation ran off the end of the file, or found nothing.
    KeyRecoveryFailed,
    /// The file carries no Wolf Pro protection markers.
    NotProtected,
    /// Wolf 3.5 stores only a hash of its protection key, so there is nothing to recover.
    ///
    /// UberWolf returns the literal string `"NOT POSSIBLE FOR WolfRPG v3.5"` here.
    NotRecoverable,
}

impl fmt::Display for ProError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CarrierTooSmall => f.write_str("Wolf Pro carrier file is too small"),
            Self::KeyRecoveryFailed => f.write_str("Wolf Pro key recovery failed"),
            Self::NotProtected => f.write_str("file is not Wolf Pro protected"),
            Self::NotRecoverable => f.write_str("Wolf 3.5 protection keys are not recoverable: only a hash is stored"),
        }
    }
}

impl core::error::Error for ProError {}
