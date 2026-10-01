//! Wolf Pro: the keys hidden in a game's own files, and undoing the protection on its data files.

use crate::{
    buffer::{FenriirBuffer, buffer_result, fail, fail_with, input, succeed},
    data::file_type_from,
    error::FenriirError,
};
use alloc::vec::Vec;
use fenriir_core::{
    crypt::KeyBuf,
    pro::{self, ProVersion, unprotect},
};

/// Which generation of Wolf Pro a file belongs to.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirProVersion {
    /// The original, with the archive key sampled straight out of the carrier.
    V1 = 0,
    /// The AES-based generation.
    V2 = 1,
    /// The ChaCha20 generation, whose archive key comes from the carrier's size alone.
    Cc2 = 2,
    /// Wolf 3.5, whose protection key is stored only as a hash.
    V35 = 3,
}

impl From<ProVersion> for FenriirProVersion {
    fn from(version: ProVersion) -> Self {
        match version {
            ProVersion::V1 => Self::V1,
            ProVersion::V2 => Self::V2,
            ProVersion::Cc2 => Self::Cc2,
            ProVersion::V35 => Self::V35,
        }
    }
}

/// The capacity of [`FenriirProArchiveKey::key`], in bytes.
pub const FENRIIR_PRO_KEY_CAPACITY: usize = 260;

// The C constant is spelled as a literal for cbindgen, which can't see into the core crate.
const _: () = assert!(FENRIIR_PRO_KEY_CAPACITY == KeyBuf::CAPACITY);

/// A recovered archive key.
#[repr(C)]
pub struct FenriirProArchiveKey {
    /// Which scheme produced it.
    pub version: FenriirProVersion,
    /// The crypt version the game's archives declare.
    pub crypt_version: u16,
    /// The key string; only the first `key_len` bytes mean anything.
    pub key: [u8; FENRIIR_PRO_KEY_CAPACITY],
    pub key_len: usize,
    /// Whether Pro v2 appended four extra bytes after the key's NUL, and if so which.
    pub has_pro_key: bool,
    pub pro_key: [u8; 4],
}

impl From<&pro::ArchiveKey> for FenriirProArchiveKey {
    fn from(key: &pro::ArchiveKey) -> Self {
        let mut bytes = [0u8; KeyBuf::CAPACITY];
        let slice = key.key.as_slice();
        bytes[..slice.len()].copy_from_slice(slice);

        Self {
            version: key.version.into(),
            crypt_version: key.crypt_version,
            key: bytes,
            key_len: slice.len(),
            has_pro_key: key.pro_key.is_some(),
            pro_key: key.pro_key.unwrap_or([0; 4]),
        }
    }
}

/// Recover a Wolf Pro game's archive key from its carrier file - one of `Game`, `List`, `Data2`,
/// `GameFile` or `BasicData2` (any extension) in the game's data folder. Open the game's other
/// archives with the key buffer - the key string, then, when `has_pro_key`, a NUL and `pro_key` -
/// through [`fenriir_archive_open_with_key`](crate::archive::fenriir_archive_open_with_key), or
/// pass it to [`fenriir_archive_open`](crate::archive::fenriir_archive_open) as an extra key.
///
/// Fills `out` and returns true on success.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_long_first_doc_paragraph,
    reason = "Keep the complete format and ownership contract together."
)]
pub unsafe extern "C" fn fenriir_pro_dxarc_key(
    carrier: *const u8,
    len: usize,
    out: *mut FenriirProArchiveKey,
    error: *mut FenriirError,
) -> bool {
    let Some(input) = (unsafe { input(carrier, len, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    // The recovery works in place, so it gets a copy.
    let mut copy = input.to_vec();
    match pro::dxarc_key(&mut copy) {
        Ok(key) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { out.write(FenriirProArchiveKey::from(&key)) };
            succeed(error);
            true
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, false),
    }
}

/// Recover a game's protection key from its `BasicData/Game.dat`. Which scheme applies is read off
/// the file; `out_version` (which may be null) receives it.
///
/// Wolf 3.5 stores only a hash of its key, which fails with
/// [`FenriirError::ProNotRecoverable`]. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_protection_key(
    game_dat: *const u8,
    len: usize,
    out_version: *mut FenriirProVersion,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(game_dat, len, error) }) else {
        return FenriirBuffer::empty();
    };

    let mut copy = input.to_vec();
    match pro::protection_key(&mut copy) {
        Ok((version, key)) => {
            if !out_version.is_null() {
                // SAFETY: checked non-null; the caller promises it is writable.
                unsafe { *out_version = version.into() };
            }
            succeed(error);
            FenriirBuffer::from_vec(key)
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, FenriirBuffer::empty()),
    }
}

/// Whether `key` looks like a real protection key rather than Wolf 3.5's "not possible" marker.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_validate_protection_key(key: *const u8, len: usize) -> bool {
    if key.is_null() {
        return false;
    }
    // SAFETY: the caller promises `key` is valid for `len` bytes.
    pro::validate_protection_key(unsafe { core::slice::from_raw_parts(key, len) })
}

/// What a Pro v1 file is, which decides how its magic is put back.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirUnprotectKind {
    /// `Game.dat`, which needs two bytes swapped and its size field rewritten.
    GameDat = 0,
    /// `CommonEvent.dat`, which needs one byte of its magic put back.
    CommonEvent = 1,
    /// Everything else.
    Other = 2,
}

const fn unprotect_kind(value: i32) -> Option<unprotect::Kind> {
    match value {
        0 => Some(unprotect::Kind::GameDat),
        1 => Some(unprotect::Kind::CommonEvent),
        2 => Some(unprotect::Kind::Other),
        _ => None,
    }
}

/// Pro v1: decrypt a data file, drop the embedded key, and put its real magic back.
///
/// `out_project_seed` (which may be null) receives the seed the paired `.project` needs for
/// [`fenriir_pro_unprotect_v1_project`] - a sign-extended byte, widened to 32 bits. Free the result
/// with [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// `kind` is a `FenriirUnprotectKind` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_unprotect_v1_dat(
    data: *const u8,
    len: usize,
    kind: i32,
    out_project_seed: *mut u32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(kind) = unprotect_kind(kind) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };

    let mut copy = input.to_vec();
    match unprotect::v1_dat(&mut copy, kind) {
        Ok((bytes, seed)) => {
            if !out_project_seed.is_null() {
                // SAFETY: checked non-null; the caller promises it is writable.
                unsafe { *out_project_seed = seed };
            }
            succeed(error);
            FenriirBuffer::from_vec(bytes)
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, FenriirBuffer::empty()),
    }
}

/// Pro v1: undo a `.project` file's XOR, given the seed its `.dat` yielded. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_unprotect_v1_project(
    data: *const u8,
    len: usize,
    seed: u32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };

    let mut copy = input.to_vec();
    unprotect::v1_project(&mut copy, seed);
    succeed(error);
    FenriirBuffer::from_vec(copy)
}

/// Wolf 3.5: undo a `.project` file's XOR, which always uses seed zero. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_unprotect_v35_project(
    data: *const u8,
    len: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };

    let mut copy = input.to_vec();
    unprotect::v35_project(&mut copy);
    succeed(error);
    FenriirBuffer::from_vec(copy)
}

/// Wolf 3.5: decrypt a protected data file. `file_type` selects the salt and the magic
/// (`Game.dat`, `CommonEvent.dat`, a database or a tileset; a map or `.project` is treated as a
/// database).
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_long_first_doc_paragraph,
    reason = "Keep the complete format and ownership contract together."
)]
pub unsafe extern "C" fn fenriir_pro_unprotect_v35_dat(
    data: *const u8,
    len: usize,
    file_type: i32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };

    let mut copy = input.to_vec();
    buffer_result(error, unprotect::v35_dat(&mut copy, file_type.pro_v3_kind()))
}

/// Rewrite the size field a `Game.dat` carries, after its length changed from `old_size`. Free the
/// result with [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_pro_game_dat_update_size(
    data: *const u8,
    len: usize,
    old_size: u32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };

    let mut copy: Vec<u8> = input.to_vec();
    buffer_result(
        error,
        unprotect::game_dat_update_size(&mut copy, old_size).map(|()| copy),
    )
}
