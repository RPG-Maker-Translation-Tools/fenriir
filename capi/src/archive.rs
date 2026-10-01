//! Opened archives, key detection, and the table of keys Wolf ships with.

#![allow(
    clippy::redundant_pub_crate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::too_long_first_doc_paragraph,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
use crate::{
    buffer::{FenriirBuffer, buffer_result, fail, fail_with, input, lend, succeed},
    builder::FenriirBuilder,
    error::FenriirError,
};
use alloc::{boxed::Box, vec::Vec};
use core::{ptr, slice};
use fenriir_core::dxa::{
    Archive,
    detect::{self, Detected, KNOWN_KEYS},
    header::Generation,
};

/// Which DXA format generation an archive or builder is.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirGeneration {
    /// DXA v1-v5.
    V5 = 0,
    /// DXA v6.
    V6 = 1,
    /// DXA v7-v8, which is what every Wolf 3.x game uses.
    V8 = 2,
}

impl From<Generation> for FenriirGeneration {
    fn from(generation: Generation) -> Self {
        match generation {
            Generation::V5 => Self::V5,
            Generation::V6 => Self::V6,
            Generation::V8 => Self::V8,
        }
    }
}

impl From<FenriirGeneration> for Generation {
    fn from(generation: FenriirGeneration) -> Self {
        match generation {
            FenriirGeneration::V5 => Self::V5,
            FenriirGeneration::V6 => Self::V6,
            FenriirGeneration::V8 => Self::V8,
        }
    }
}

/// Read a generation passed from C, which may be any integer.
pub(crate) const fn generation_from(value: i32) -> Option<Generation> {
    match value {
        0 => Some(Generation::V5),
        1 => Some(Generation::V6),
        2 => Some(Generation::V8),
        _ => None,
    }
}

/// An opened archive, which owns its bytes, and the key that worked.
pub struct FenriirArchive {
    inner: Archive<'static>,
    key: Vec<u8>,
}

impl FenriirArchive {
    fn boxed(inner: Archive<'static>, key: &[u8]) -> *mut Self {
        Box::into_raw(Box::new(Self {
            inner,
            key: key.to_vec(),
        }))
    }
}

/// Read `count` caller-supplied keys out of two parallel arrays.
pub(crate) unsafe fn extra_keys<'a>(
    keys: *const *const u8,
    lens: *const usize,
    count: usize,
    error: *mut FenriirError,
) -> Option<Vec<&'a [u8]>> {
    if count == 0 {
        return Some(Vec::new());
    }
    if keys.is_null() || lens.is_null() {
        return fail(error, FenriirError::NullArgument, None);
    }
    let mut extra: Vec<&[u8]> = Vec::with_capacity(count);
    for i in 0..count {
        // SAFETY: the caller promises both arrays hold `count` valid entries, and that each
        // pointer is valid for its stated length.
        let (key, key_len) = unsafe { (*keys.add(i), *lens.add(i)) };
        if key.is_null() {
            return fail(error, FenriirError::NullArgument, None);
        }
        extra.push(unsafe { slice::from_raw_parts(key, key_len) });
    }
    Some(extra)
}

/// Open an archive, working out its key.
///
/// `extra_keys` / `extra_key_lens` are `extra_key_count` candidate keys tried alongside the
/// built-in Wolf ones - a Wolf Pro game's key comes from `fenriir_pro_dxarc_key`. Either array
/// may be null when the count is 0. The input is copied.
///
/// Returns null on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_open(
    bytes: *const u8,
    len: usize,
    extra_keys_ptr: *const *const u8,
    extra_key_lens: *const usize,
    extra_key_count: usize,
    error: *mut FenriirError,
) -> *mut FenriirArchive {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return ptr::null_mut();
    };
    let Some(extra) = (unsafe { extra_keys(extra_keys_ptr, extra_key_lens, extra_key_count, error) }) else {
        return ptr::null_mut();
    };

    match detect::open_owned(input.to_vec(), &extra) {
        Ok((archive, detected)) => {
            succeed(error);
            // A Pro archive opens only under one of the extra keys, so this finds a key.
            FenriirArchive::boxed(archive, detected.key().unwrap_or_default())
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

/// Open an archive with exactly this key, skipping detection.
///
/// As in DxLib, the key string ends at its first NUL and at 63 bytes, but a Wolf Pro key's bytes
/// past that NUL are still read: pass the key string, then - when it has one - a NUL and its
/// four-byte Pro key. The input is copied.
///
/// Returns null on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_open_with_key(
    bytes: *const u8,
    len: usize,
    key: *const u8,
    key_len: usize,
    error: *mut FenriirError,
) -> *mut FenriirArchive {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return ptr::null_mut();
    };
    let Some(key) = (unsafe { crate::buffer::input(key, key_len, error) }) else {
        return ptr::null_mut();
    };

    match Archive::open_owned(input.to_vec(), key) {
        Ok(archive) => {
            succeed(error);
            FenriirArchive::boxed(archive, key)
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

/// Free an archive opened by [`fenriir_archive_open`]. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_free(archive: *mut FenriirArchive) {
    if !archive.is_null() {
        // SAFETY: the caller promises this came from one of the `fenriir_archive_open*` functions
        // and has not already been freed.
        drop(unsafe { Box::from_raw(archive) });
    }
}

/// What an archive's header says about it.
#[repr(C)]
pub struct FenriirArchiveInfo {
    pub generation: FenriirGeneration,
    /// The header's version field.
    pub version: u16,
    /// Wolf's crypt version, from the high half of the header flags. 0 before Wolf 3.x.
    pub crypt_version: u16,
    /// The code page entry names are stored in: 932 for Shift-JIS, 0 before DXA v4.
    pub char_code_format: u32,
    /// Offset the entries' data addresses are relative to.
    pub data_start: u64,
    pub entry_count: usize,
}

/// Fill `out` with an archive's header facts. Returns false for a null archive or `out`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_info(archive: *const FenriirArchive, out: *mut FenriirArchiveInfo) -> bool {
    // SAFETY: the caller promises a valid pointer or null, which `as_ref` handles.
    let Some(archive) = (unsafe { archive.as_ref() }) else {
        return false;
    };
    if out.is_null() {
        return false;
    }

    let inner = &archive.inner;
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe {
        out.write(FenriirArchiveInfo {
            generation: inner.generation().into(),
            version: inner.version(),
            crypt_version: inner.head().crypt_version(),
            char_code_format: inner.char_code_format(),
            data_start: inner.data_start(),
            entry_count: inner.entries().len(),
        });
    }
    true
}

/// How many files the archive holds. Zero for a null pointer.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_entry_count(archive: *const FenriirArchive) -> usize {
    // SAFETY: as `fenriir_archive_info`.
    unsafe { archive.as_ref() }.map_or(0, |archive| archive.inner.entries().len())
}

/// One entry's path, as raw bytes in the archive's own code page - often Shift-JIS, and never
/// transcoded here.
///
/// The pointer borrows from the archive and is invalidated by [`fenriir_archive_free`]. Returns
/// null for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_entry_name(
    archive: *const FenriirArchive,
    index: usize,
    out_len: *mut usize,
) -> *const u8 {
    // SAFETY: as `fenriir_archive_info`.
    let Some(entry) = (unsafe { archive.as_ref() }).and_then(|archive| archive.inner.entries().get(index)) else {
        return ptr::null();
    };
    lend(&entry.path, out_len)
}

/// One entry's size once decompressed. Zero for a bad index.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_entry_size(archive: *const FenriirArchive, index: usize) -> u64 {
    // SAFETY: as `fenriir_archive_info`.
    unsafe { archive.as_ref() }
        .and_then(|archive| archive.inner.entries().get(index))
        .map_or(0, |entry| entry.size)
}

/// Everything the file table records about one entry.
#[repr(C)]
pub struct FenriirEntryInfo {
    /// The path, borrowed from the archive, in the archive's code page.
    pub path: *const u8,
    pub path_len: usize,
    /// Size once decompressed.
    pub size: u64,
    /// Win32 file attributes.
    pub attributes: u64,
    /// Creation, last-access and last-write times, as Win32 `FILETIME`s.
    pub time: [u64; 3],
    /// Offset of the data, relative to the archive's data start.
    pub data_address: u64,
    /// Whether the entry is LZ-compressed, and if so its compressed size.
    pub has_press_size: bool,
    pub press_size: u64,
    /// Whether the entry is Huffman-coded, and if so its coded size. DXA v8 only.
    pub has_huff_size: bool,
    pub huff_size: u64,
}

/// Fill `out` with one entry's file-table record. Returns false for a bad index or a null
/// argument.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_entry_info(
    archive: *const FenriirArchive,
    index: usize,
    out: *mut FenriirEntryInfo,
) -> bool {
    // SAFETY: as `fenriir_archive_info`.
    let Some(entry) = (unsafe { archive.as_ref() }).and_then(|archive| archive.inner.entries().get(index)) else {
        return false;
    };
    if out.is_null() {
        return false;
    }

    let head = entry.head();
    let (press, huff) = entry.compressed_sizes();
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe {
        out.write(FenriirEntryInfo {
            path: entry.path.as_ptr(),
            path_len: entry.path.len(),
            size: entry.size,
            attributes: head.attributes,
            time: head.time,
            data_address: head.data_address,
            has_press_size: press.is_some(),
            press_size: press.unwrap_or(0),
            has_huff_size: huff.is_some(),
            huff_size: huff.unwrap_or(0),
        });
    }
    true
}

/// The key the archive was opened with, borrowed from it. Null for a null archive.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_key(archive: *const FenriirArchive, out_len: *mut usize) -> *const u8 {
    // SAFETY: as `fenriir_archive_info`.
    let Some(archive) = (unsafe { archive.as_ref() }) else {
        return ptr::null();
    };
    lend(&archive.key, out_len)
}

/// Read one file out of the archive, decompressing and decrypting it.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_read(
    archive: *const FenriirArchive,
    index: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_archive_info`.
    let Some(archive) = (unsafe { archive.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    let Some(entry) = archive.inner.entries().get(index) else {
        return fail(error, FenriirError::OutOfRange, FenriirBuffer::empty());
    };

    buffer_result(error, archive.inner.read(entry))
}

/// Read one file exactly as the archive stores it - decrypted and decompressed, but keeping Wolf's
/// anti-extraction notice, which [`fenriir_archive_read`] strips from `Game.dat` and the databases.
/// `fenriir_builder_replace` puts the notice back by itself, so a repack does not need this.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_read_raw(
    archive: *const FenriirArchive,
    index: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_archive_info`.
    let Some(archive) = (unsafe { archive.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    let Some(entry) = archive.inner.entries().get(index) else {
        return fail(error, FenriirError::OutOfRange, FenriirBuffer::empty());
    };

    buffer_result(error, archive.inner.read_raw(entry))
}

/// Turn an opened archive back into a builder that repacks it: same tables in the same order,
/// same per-file keys, same compression decisions. Nothing changed means nothing changes.
///
/// Returns null on failure. The builder is consumed by
/// `fenriir_builder_finish`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_archive_rebuild(
    archive: *const FenriirArchive,
    error: *mut FenriirError,
) -> *mut FenriirBuilder {
    // SAFETY: as `fenriir_archive_info`.
    let Some(archive) = (unsafe { archive.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    };

    match archive.inner.rebuild() {
        Ok(builder) => {
            succeed(error);
            FenriirBuilder::boxed(builder)
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

// ----------------------------------------------------------------------------------- detection

/// What [`fenriir_detect`] found.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirDetectedKind {
    /// One of the keys built into Wolf: see [`fenriir_known_key`].
    Known = 0,
    /// One of the caller's extra keys.
    Custom = 1,
    /// A Wolf Pro archive: the key has to be derived from the game's carrier file with
    /// `fenriir_pro_dxarc_key`. `key` is null.
    NeedsProKey = 2,
}

#[repr(C)]
pub struct FenriirDetected {
    pub kind: FenriirDetectedKind,
    /// The crypt version the header declared, or 0 when it could not be read.
    pub crypt_version: u16,
    /// The key that opens the archive, borrowed from the library's key table or from the caller's
    /// `extra_keys`. Null for [`FenriirDetectedKind::NeedsProKey`].
    pub key: *const u8,
    pub key_len: usize,
}

/// Work out which key an archive needs, without opening it fully.
///
/// Takes the same extra keys as [`fenriir_archive_open`]. Fills `out` and returns true on success.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_detect(
    bytes: *const u8,
    len: usize,
    extra_keys_ptr: *const *const u8,
    extra_key_lens: *const usize,
    extra_key_count: usize,
    out: *mut FenriirDetected,
    error: *mut FenriirError,
) -> bool {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return false;
    };
    let Some(extra) = (unsafe { extra_keys(extra_keys_ptr, extra_key_lens, extra_key_count, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    let detected = match detect::detect(input, &extra) {
        Ok(detected) => detected,
        Err(err) => return fail_with(error, FenriirError::from(&err), &err, false),
    };

    let crypt_version = detect::crypt_version(input).unwrap_or(0);
    let (kind, key) = match &detected {
        Detected::Known(_) => (FenriirDetectedKind::Known, detected.key()),
        Detected::Custom(_) => (FenriirDetectedKind::Custom, detected.key()),
        Detected::NeedsProKey { .. } => (FenriirDetectedKind::NeedsProKey, None),
    };

    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe {
        out.write(FenriirDetected {
            kind,
            crypt_version,
            key: key.map_or(ptr::null(), <[u8]>::as_ptr),
            key_len: key.map_or(0, <[u8]>::len),
        });
    }
    succeed(error);
    true
}

/// Read the crypt version a v8 archive declares, without needing a key. Only v8 stores its header
/// in the clear, so this fails for older archives. Returns true and fills `out` on success.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_detect_crypt_version(
    bytes: *const u8,
    len: usize,
    out: *mut u16,
    error: *mut FenriirError,
) -> bool {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    match detect::crypt_version(input) {
        Ok(version) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { *out = version };
            succeed(error);
            true
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, false),
    }
}

/// One of the keys built into Wolf, or into a game known to use its own.
#[repr(C)]
pub struct FenriirKnownKey {
    /// A human-readable name, as UTF-8, not NUL-terminated.
    pub name: *const u8,
    pub name_len: usize,
    pub crypt_version: u16,
    pub generation: FenriirGeneration,
    /// The key string, borrowed from the library's static table.
    pub key: *const u8,
    pub key_len: usize,
}

fn known_key(key: &detect::KnownKey, out: *mut FenriirKnownKey) {
    // SAFETY: only called with a non-null `out` the caller promises is writable.
    unsafe {
        out.write(FenriirKnownKey {
            name: key.name.as_ptr(),
            name_len: key.name.len(),
            crypt_version: key.crypt_version,
            generation: key.generation.into(),
            key: key.key.as_ptr(),
            key_len: key.key.len(),
        });
    }
}

/// How many keys the library's built-in table holds.
#[unsafe(no_mangle)]
pub extern "C" fn fenriir_known_key_count() -> usize {
    KNOWN_KEYS.len()
}

/// Fill `out` with built-in key number `index`. Returns false for a bad index or null `out`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_known_key(index: usize, out: *mut FenriirKnownKey) -> bool {
    match KNOWN_KEYS.get(index) {
        Some(key) if !out.is_null() => {
            known_key(key, out);
            true
        }
        _ => false,
    }
}

/// Fill `out` with the built-in key for a non-zero crypt version. Returns false when there is none.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_key_for(crypt_version: u16, out: *mut FenriirKnownKey) -> bool {
    match detect::key_for(crypt_version) {
        Some(key) if !out.is_null() => {
            known_key(key, out);
            true
        }
        _ => false,
    }
}
