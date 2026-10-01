//! `.wolfx` files: cracking their keys out of a game's own event scripts, and the primitives that
//! needs.

use crate::{
    buffer::{FenriirBuffer, fail, fail_with, input, lend, optional_input, succeed},
    data::{Failure, FenriirDecoded, finish},
    error::FenriirError,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::ptr;
use fenriir_core::{
    error::WolfxError,
    rpg::{bytes::Bytes, coder::FileType as CoderFileType, common_events::CommonEvents, map::Map},
    wolfx::{self, Cracked, DECRYPT_BLOB_SIZE, Dictionary, STATIC_BLOB_SIZE},
};
use serde::Serialize;

/// The size, in bytes, of the static blob `fenriir_wolfx_static_blob` writes.
pub const FENRIIR_WOLFX_STATIC_BLOB_SIZE: usize = 64;

/// The size, in bytes, of the decrypt blob `fenriir_wolfx_decrypt_blob` writes.
pub const FENRIIR_WOLFX_DECRYPT_BLOB_SIZE: usize = 256;

// The C constants are spelled as literals for cbindgen, which can't see into the core crate.
const _: () = {
    assert!(FENRIIR_WOLFX_STATIC_BLOB_SIZE == STATIC_BLOB_SIZE);
    assert!(FENRIIR_WOLFX_DECRYPT_BLOB_SIZE == DECRYPT_BLOB_SIZE);
};

/// Every key and variable value a game ever assigns - what cracking a `.wolfx` file searches.
pub struct FenriirDictionary {
    inner: Dictionary,
}

impl FenriirDictionary {
    pub(crate) fn from_inner(inner: Dictionary) -> *mut Self {
        Box::into_raw(Box::new(Self { inner }))
    }
}

/// An empty dictionary.
#[unsafe(no_mangle)]
pub extern "C" fn fenriir_dictionary_new() -> *mut FenriirDictionary {
    FenriirDictionary::from_inner(Dictionary::new())
}

/// Free a dictionary. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_free(dictionary: *mut FenriirDictionary) {
    if !dictionary.is_null() {
        // SAFETY: the caller promises this came from a function that returns a
        // `FenriirDictionary*` and has not been freed.
        drop(unsafe { Box::from_raw(dictionary) });
    }
}

/// Record a `.wolfx` key a `SetWolfxKey` command sets. The empty key is always present.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_add_key(
    dictionary: *mut FenriirDictionary,
    key: *const u8,
    len: usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: the caller promises a valid pointer or null, which `as_mut` handles.
    let Some(dictionary) = (unsafe { dictionary.as_mut() }) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let Some(key) = (unsafe { optional_input(key, len, error) }) else {
        return false;
    };

    dictionary.inner.keys.insert(key.to_vec());
    succeed(error);
    true
}

/// Record a value assigned to string variable `index`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_add_string(
    dictionary: *mut FenriirDictionary,
    index: u32,
    value: *const u8,
    len: usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: as `fenriir_dictionary_add_key`.
    let Some(dictionary) = (unsafe { dictionary.as_mut() }) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let Some(value) = (unsafe { optional_input(value, len, error) }) else {
        return false;
    };

    dictionary
        .inner
        .string_values
        .entry(index)
        .or_default()
        .insert(value.to_vec());
    succeed(error);
    true
}

/// Record a value assigned to numeric variable `index`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_add_int(
    dictionary: *mut FenriirDictionary,
    index: u32,
    value: u32,
) -> bool {
    // SAFETY: as `fenriir_dictionary_add_key`.
    let Some(dictionary) = (unsafe { dictionary.as_mut() }) else {
        return false;
    };

    dictionary.inner.int_values.entry(index).or_default().insert(value);
    true
}

/// How much a dictionary holds.
#[repr(C)]
pub struct FenriirDictionaryCounts {
    /// Distinct `.wolfx` keys.
    pub keys: usize,
    /// String variables with at least one recorded value, and the values across all of them.
    pub string_variables: usize,
    pub string_values: usize,
    /// Numeric variables with at least one recorded value, and the values across all of them.
    pub int_variables: usize,
    pub int_values: usize,
}

/// Fill `out` with a dictionary's sizes. Returns false for a null argument.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_counts(
    dictionary: *const FenriirDictionary,
    out: *mut FenriirDictionaryCounts,
) -> bool {
    // SAFETY: as `fenriir_dictionary_add_key`.
    let Some(dictionary) = (unsafe { dictionary.as_ref() }) else {
        return false;
    };
    if out.is_null() {
        return false;
    }

    let inner = &dictionary.inner;
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe {
        out.write(FenriirDictionaryCounts {
            keys: inner.keys.len(),
            string_variables: inner.string_values.len(),
            string_values: inner.string_values.values().map(BTreeSet::len).sum(),
            int_variables: inner.int_values.len(),
            int_values: inner.int_values.values().map(BTreeSet::len).sum(),
        });
    }
    true
}

#[derive(Serialize)]
struct DictionaryJson<'a> {
    keys: Vec<Bytes<'a>>,
    string_values: BTreeMap<u32, Vec<Bytes<'a>>>,
    int_values: BTreeMap<u32, Vec<u32>>,
}

/// A dictionary as JSON: `keys`, `string_values` (variable index to values) and `int_values`.
///
/// Text is serialised as a string when it is valid UTF-8 and as a list of byte values when not.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_dictionary_to_json(
    dictionary: *const FenriirDictionary,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_dictionary_add_key`.
    let Some(dictionary) = (unsafe { dictionary.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };

    let inner = &dictionary.inner;
    let json = DictionaryJson {
        keys: inner.keys.iter().map(|key| Bytes::from(key.as_slice())).collect(),
        string_values: inner
            .string_values
            .iter()
            .map(|(index, values)| {
                (
                    *index,
                    values.iter().map(|value| Bytes::from(value.as_slice())).collect(),
                )
            })
            .collect(),
        int_values: inner
            .int_values
            .iter()
            .map(|(index, values)| (*index, values.iter().copied().collect()))
            .collect(),
    };

    finish(
        error,
        serde_json::to_vec(&json).map_err(|err| Failure::new(FenriirError::Json, alloc::format!("{err}"))),
    )
}

/// Build a dictionary out of a game's own event scripts: every map page and common event among
/// `files` is walked, and every value assigned to a variable and every `.wolfx` key set is
/// recorded. Files of other types are skipped. `files` is an array of `count` decoded files.
///
/// Returns null on failure.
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
pub unsafe extern "C" fn fenriir_wolfx_harvest(
    files: *const *const FenriirDecoded,
    count: usize,
    error: *mut FenriirError,
) -> *mut FenriirDictionary {
    if count > 0 && files.is_null() {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    }

    let mut dictionary = Dictionary::new();
    for i in 0..count {
        // SAFETY: the caller promises `files` holds `count` entries, each null or valid.
        let Some(decoded) = (unsafe { (*files.add(i)).as_ref() }) else {
            return fail(error, FenriirError::NullArgument, ptr::null_mut());
        };

        match decoded.file_type() {
            CoderFileType::Map => match Map::parse(&mut decoded.cursor()) {
                Ok(map) => dictionary.harvest(
                    map.events
                        .iter()
                        .flat_map(|event| &event.pages)
                        .flat_map(|page| &page.commands),
                ),
                Err(err) => return fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
            },
            CoderFileType::CommonEvent => match CommonEvents::parse(&mut decoded.cursor()) {
                Ok(events) => dictionary.harvest(events.events.iter().flat_map(|event| &event.commands)),
                Err(err) => return fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
            },
            _ => {}
        }
    }

    succeed(error);
    FenriirDictionary::from_inner(dictionary)
}

// -------------------------------------------------------------------------------- cracking

/// A decrypted `.wolfx` file and the parameters that opened it. Free it with
/// [`fenriir_cracked_free`].
pub struct FenriirCracked {
    inner: Cracked,
}

fn cracked(out: *mut FenriirError, result: Result<Cracked, WolfxError>) -> *mut FenriirCracked {
    match result {
        Ok(inner) => {
            succeed(out);
            Box::into_raw(Box::new(FenriirCracked { inner }))
        }
        Err(err) => fail_with(out, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

/// Free a cracked file. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_free(cracked: *mut FenriirCracked) {
    if !cracked.is_null() {
        // SAFETY: the caller promises this came from `fenriir_wolfx_decrypt` or
        // `fenriir_wolfx_crack` and has not been freed.
        drop(unsafe { Box::from_raw(cracked) });
    }
}

/// Decrypt a `.wolfx` file with known parameters: its key, the magic string and the magic number.
///
/// Returns null on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_decrypt(
    enc: *const u8,
    enc_len: usize,
    key: *const u8,
    key_len: usize,
    magic_str: *const u8,
    magic_str_len: usize,
    magic_int: u32,
    error: *mut FenriirError,
) -> *mut FenriirCracked {
    let Some(enc) = (unsafe { input(enc, enc_len, error) }) else {
        return ptr::null_mut();
    };
    let (Some(key), Some(magic_str)) = (unsafe { optional_input(key, key_len, error) }, unsafe {
        optional_input(magic_str, magic_str_len, error)
    }) else {
        return ptr::null_mut();
    };

    cracked(error, wolfx::decrypt(enc, key, magic_str, magic_int))
}

/// Crack a `.wolfx` file by searching a dictionary for the parameters that open it. A previous
/// result for another file of the same game may be passed as `hint` (or null), which is tried first.
///
/// Returns null on failure, with [`FenriirError::WolfxNoKey`] when nothing in the dictionary works.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_crack(
    enc: *const u8,
    enc_len: usize,
    dictionary: *const FenriirDictionary,
    hint: *const FenriirCracked,
    error: *mut FenriirError,
) -> *mut FenriirCracked {
    let Some(enc) = (unsafe { input(enc, enc_len, error) }) else {
        return ptr::null_mut();
    };
    // SAFETY: the caller promises valid pointers or null, which `as_ref` handles.
    let Some(dictionary) = (unsafe { dictionary.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, ptr::null_mut());
    };
    let hint = unsafe { hint.as_ref() }.map(|hint| &hint.inner);

    cracked(error, wolfx::crack(enc, &dictionary.inner, hint))
}

/// The decrypted payload, borrowed from the handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_payload(cracked: *const FenriirCracked, out_len: *mut usize) -> *const u8 {
    // SAFETY: as `fenriir_wolfx_crack`.
    unsafe { cracked.as_ref() }.map_or(ptr::null(), |cracked| lend(cracked.inner.payload(), out_len))
}

/// Where the payload starts within the decrypted data. Zero for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_data_offset(cracked: *const FenriirCracked) -> usize {
    // SAFETY: as `fenriir_wolfx_crack`.
    unsafe { cracked.as_ref() }.map_or(0, |cracked| cracked.inner.data_offset)
}

/// The key that opened the file, borrowed from the handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_key(cracked: *const FenriirCracked, out_len: *mut usize) -> *const u8 {
    // SAFETY: as `fenriir_wolfx_crack`.
    unsafe { cracked.as_ref() }.map_or(ptr::null(), |cracked| lend(&cracked.inner.key, out_len))
}

/// The magic string that opened the file, borrowed from the handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_magic_str(cracked: *const FenriirCracked, out_len: *mut usize) -> *const u8 {
    // SAFETY: as `fenriir_wolfx_crack`.
    unsafe { cracked.as_ref() }.map_or(ptr::null(), |cracked| lend(&cracked.inner.magic_str, out_len))
}

/// The magic number that opened the file. Zero for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_cracked_magic_int(cracked: *const FenriirCracked) -> u32 {
    // SAFETY: as `fenriir_wolfx_crack`.
    unsafe { cracked.as_ref() }.map_or(0, |cracked| cracked.inner.magic_int)
}

// ------------------------------------------------------------------------------- primitives

/// The 32-bit FNV-1 hash `.wolfx` files use.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_fnv1(data: *const u8, len: usize) -> u32 {
    if data.is_null() {
        return wolfx::fnv1(&[]);
    }
    // SAFETY: the caller promises `data` is valid for `len` bytes.
    wolfx::fnv1(unsafe { core::slice::from_raw_parts(data, len) })
}

/// Derive the 64-byte static blob from a key and write it to `out`, which must be writable for
/// `FENRIIR_WOLFX_STATIC_BLOB_SIZE` bytes.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_static_blob(
    key: *const u8,
    len: usize,
    out: *mut u8,
    error: *mut FenriirError,
) -> bool {
    let Some(key) = (unsafe { optional_input(key, len, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    // SAFETY: checked non-null; the caller promises it is writable for 64 bytes. `[u8; N]` has
    // alignment 1, so the cast cannot misalign it.
    unsafe { out.cast::<[u8; STATIC_BLOB_SIZE]>().write(wolfx::static_blob(key)) };
    succeed(error);
    true
}

/// Derive the 256-byte decrypt blob from a seed and a static blob and write it to `out`.
///
/// `static_blob` must be readable for `FENRIIR_WOLFX_STATIC_BLOB_SIZE` bytes and `out` writable for
/// `FENRIIR_WOLFX_DECRYPT_BLOB_SIZE`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_decrypt_blob(
    seed: u32,
    static_blob: *const u8,
    out: *mut u8,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: the caller promises valid pointers or null, which `as_ref` handles; `[u8; N]` has
    // alignment 1, so the cast cannot misalign it.
    let Some(static_blob) = (unsafe { static_blob.cast::<[u8; STATIC_BLOB_SIZE]>().as_ref() }) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    // SAFETY: checked non-null; the caller promises it is writable for 256 bytes.
    unsafe {
        out.cast::<[u8; DECRYPT_BLOB_SIZE]>()
            .write(wolfx::decrypt_blob(seed, static_blob));
    };
    succeed(error);
    true
}

/// Where a `.wolfx` file's data starts, as a function of its static blob, which must be readable
/// for `FENRIIR_WOLFX_STATIC_BLOB_SIZE` bytes.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_data_offset(static_blob: *const u8) -> usize {
    // SAFETY: as `fenriir_wolfx_decrypt_blob`.
    unsafe { static_blob.cast::<[u8; STATIC_BLOB_SIZE]>().as_ref() }.map_or(0, wolfx::data_offset)
}

/// Whether a payload matches its five-byte checksum, which `checksum` must be readable for.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolfx_validate_checksum(payload: *const u8, len: usize, checksum: *const u8) -> bool {
    // SAFETY: as `fenriir_wolfx_decrypt_blob`.
    let Some(checksum) = (unsafe { checksum.cast::<[u8; 5]>().as_ref() }) else {
        return false;
    };
    let payload = if payload.is_null() {
        &[]
    } else {
        // SAFETY: the caller promises `payload` is valid for `len` bytes.
        unsafe { core::slice::from_raw_parts(payload, len) }
    };
    wolfx::validate_checksum(payload, checksum)
}
