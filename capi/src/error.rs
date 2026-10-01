//! Error codes - one for every variant the Rust crate can fail with - and the text behind them.

#![allow(
    clippy::must_use_candidate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::redundant_pub_crate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
use alloc::string::String;
use core::{ffi::c_char, fmt::Display};
use fenriir_core::error::{DxaError, ProError, WolfError, WolfxError};

/// What went wrong, or [`FenriirError::Ok`].
///
/// `repr(C)` so the out-parameters this is written through have the size of a C `enum`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirError {
    Ok = 0,
    /// A required pointer was null.
    NullArgument = 1,
    /// An index was past the end.
    OutOfRange = 2,
    /// An argument was not valid: an unknown enum value, text that is not UTF-8, a malformed key.
    InvalidArgument = 3,
    /// The JSON did not parse, or did not match the shape expected.
    Json = 4,
    /// A filesystem operation failed.
    Io = 5,
    /// Nothing that looks like a Wolf game is at the path.
    NotAGame = 6,
    /// An archive entry's name would escape the output directory.
    UnsafePath = 7,

    /// An archive ended in the middle of something.
    DxaTruncated = 8,
    /// An archive's tables do not hang together - which is also what a wrong key looks like.
    DxaCorrupt = 9,
    /// The data is not a DXA archive.
    DxaBadMagic = 10,
    /// An archive version this library does not handle.
    DxaUnsupportedVersion = 11,
    /// No key opened the archive.
    DxaUndecryptable = 12,

    /// A data file's magic did not match.
    WolfBadMagic = 13,
    /// A data file ended in the middle of something.
    WolfTruncated = 14,
    /// A data file's structure did not hold up.
    WolfMalformed = 15,
    /// A decryption step rejected the data file.
    WolfDecrypt = 16,
    /// A data file had bytes left over after parsing.
    WolfTrailingBytes = 17,

    /// The data is not a `.wolfx` file.
    WolfxNotWolfx = 18,
    /// A `.wolfx` file is too short to hold its header.
    WolfxTooShort = 19,
    /// A `.wolfx` file's checksum did not match.
    WolfxChecksumMismatch = 20,
    /// No key in the dictionary opens the `.wolfx` file.
    WolfxNoKey = 21,

    /// A Wolf Pro carrier file is too small to hold a key.
    ProCarrierTooSmall = 22,
    /// No Wolf Pro key could be recovered.
    ProKeyRecoveryFailed = 23,
    /// The file is not Wolf Pro protected.
    ProNotProtected = 24,
    /// The protection key cannot be recovered from this file (Wolf 3.5).
    ProNotRecoverable = 25,

    /// Two archive entries would be extracted to the same file.
    Collision = 26,
}

impl FenriirError {
    /// A short, stable name for the code.
    pub const fn name(self) -> &'static core::ffi::CStr {
        match self {
            Self::Ok => c"ok",
            Self::NullArgument => c"null argument",
            Self::OutOfRange => c"out of range",
            Self::InvalidArgument => c"invalid argument",
            Self::Json => c"json",
            Self::Io => c"io",
            Self::NotAGame => c"not a game",
            Self::UnsafePath => c"unsafe path",
            Self::DxaTruncated => c"archive truncated",
            Self::DxaCorrupt => c"archive corrupt",
            Self::DxaBadMagic => c"archive bad magic",
            Self::DxaUnsupportedVersion => c"archive unsupported version",
            Self::DxaUndecryptable => c"archive undecryptable",
            Self::WolfBadMagic => c"data file bad magic",
            Self::WolfTruncated => c"data file truncated",
            Self::WolfMalformed => c"data file malformed",
            Self::WolfDecrypt => c"data file decrypt",
            Self::WolfTrailingBytes => c"data file trailing bytes",
            Self::WolfxNotWolfx => c"not a wolfx file",
            Self::WolfxTooShort => c"wolfx too short",
            Self::WolfxChecksumMismatch => c"wolfx checksum mismatch",
            Self::WolfxNoKey => c"wolfx no key",
            Self::ProCarrierTooSmall => c"pro carrier too small",
            Self::ProKeyRecoveryFailed => c"pro key recovery failed",
            Self::ProNotProtected => c"pro not protected",
            Self::ProNotRecoverable => c"pro not recoverable",
            Self::Collision => c"name collision",
        }
    }
}

impl From<&DxaError> for FenriirError {
    fn from(error: &DxaError) -> Self {
        match error {
            DxaError::Truncated { .. } => Self::DxaTruncated,
            DxaError::Corrupt { .. } => Self::DxaCorrupt,
            DxaError::Invalid { .. } => Self::InvalidArgument,
            DxaError::BadMagic => Self::DxaBadMagic,
            DxaError::UnsupportedVersion { .. } => Self::DxaUnsupportedVersion,
            DxaError::Undecryptable { .. } => Self::DxaUndecryptable,
        }
    }
}

impl From<&WolfError> for FenriirError {
    fn from(error: &WolfError) -> Self {
        match error {
            WolfError::BadMagic => Self::WolfBadMagic,
            WolfError::Truncated { .. } => Self::WolfTruncated,
            WolfError::Decrypt { .. } => Self::WolfDecrypt,
            WolfError::TrailingBytes { .. } => Self::WolfTrailingBytes,
            WolfError::Malformed { .. } => Self::WolfMalformed,
            WolfError::Invalid { .. } => Self::InvalidArgument,
        }
    }
}

impl From<&WolfxError> for FenriirError {
    fn from(error: &WolfxError) -> Self {
        match error {
            WolfxError::NotWolfx => Self::WolfxNotWolfx,
            WolfxError::TooShort => Self::WolfxTooShort,
            WolfxError::ChecksumMismatch => Self::WolfxChecksumMismatch,
            WolfxError::NoKey => Self::WolfxNoKey,
        }
    }
}

impl From<&ProError> for FenriirError {
    fn from(error: &ProError) -> Self {
        match error {
            ProError::CarrierTooSmall => Self::ProCarrierTooSmall,
            ProError::KeyRecoveryFailed => Self::ProKeyRecoveryFailed,
            ProError::NotProtected => Self::ProNotProtected,
            ProError::NotRecoverable => Self::ProNotRecoverable,
        }
    }
}

#[cfg(feature = "std")]
mod last {
    use alloc::string::String;
    use core::cell::RefCell;

    std::thread_local! {
        static LAST: RefCell<String> = const { RefCell::new(String::new()) };
    }

    pub fn set(message: String) {
        LAST.with(|last| *last.borrow_mut() = message);
    }

    pub fn with<T>(read: impl FnOnce(&str) -> T) -> T {
        LAST.with(|last| read(&last.borrow()))
    }
}

/// Remember what went wrong on this thread, for [`fenriir_last_error_message`].
///
/// Without `std` there is nowhere to keep it, so this does nothing.
pub(crate) fn remember(message: String) {
    #[cfg(feature = "std")]
    last::set(message);
    #[cfg(not(feature = "std"))]
    drop(message);
}

/// The formatted text of a Rust error, for [`remember`].
pub(crate) fn describe(error: &impl Display) -> String {
    alloc::format!("{error}")
}

/// A short, stable name for an error code, as a NUL-terminated string that lives forever.
///
/// Unknown values come back as `"unknown"`.
#[unsafe(no_mangle)]
pub extern "C" fn fenriir_error_name(error: i32) -> *const c_char {
    const ALL: [FenriirError; 27] = [
        FenriirError::Ok,
        FenriirError::NullArgument,
        FenriirError::OutOfRange,
        FenriirError::InvalidArgument,
        FenriirError::Json,
        FenriirError::Io,
        FenriirError::NotAGame,
        FenriirError::UnsafePath,
        FenriirError::DxaTruncated,
        FenriirError::DxaCorrupt,
        FenriirError::DxaBadMagic,
        FenriirError::DxaUnsupportedVersion,
        FenriirError::DxaUndecryptable,
        FenriirError::WolfBadMagic,
        FenriirError::WolfTruncated,
        FenriirError::WolfMalformed,
        FenriirError::WolfDecrypt,
        FenriirError::WolfTrailingBytes,
        FenriirError::WolfxNotWolfx,
        FenriirError::WolfxTooShort,
        FenriirError::WolfxChecksumMismatch,
        FenriirError::WolfxNoKey,
        FenriirError::ProCarrierTooSmall,
        FenriirError::ProKeyRecoveryFailed,
        FenriirError::ProNotProtected,
        FenriirError::ProNotRecoverable,
        FenriirError::Collision,
    ];

    ALL.iter()
        .find(|code| **code as i32 == error)
        .map_or(c"unknown", |code| code.name())
        .as_ptr()
}

/// The formatted text of the last failure on the calling thread, such as
/// `"archive: ... corrupt: file table"`, as UTF-8 (not NUL-terminated).
///
/// The pointer is valid until the next failing call on this thread; copy it if you need it
/// longer. Empty before any failure, and always empty in a build without `std`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_last_error_message(out_len: *mut usize) -> *const u8 {
    #[cfg(feature = "std")]
    let (ptr, len) = last::with(|message| (message.as_ptr(), message.len()));
    #[cfg(not(feature = "std"))]
    let (ptr, len) = (c"".as_ptr().cast::<u8>(), 0);

    if !out_len.is_null() {
        // SAFETY: checked non-null; the caller promises it is writable.
        unsafe { *out_len = len };
    }
    ptr
}
