//! Bytes crossing the boundary: library-owned buffers, caller input, and failure reporting.
//!
//! ```c
//! FenriirBuffer raw = fenriir_archive_read(archive, index, &error);
//! if (raw.data) fwrite(raw.data, 1, raw.len, output);
//! fenriir_buffer_free(raw);
//! ```

use crate::error::FenriirError;
#[cfg(feature = "std")]
use crate::error::{describe, remember};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt::Display, ptr, slice};

/// A run of bytes this library allocated.
#[repr(C)]
pub struct FenriirBuffer {
    pub data: *mut u8,
    pub len: usize,
}

impl FenriirBuffer {
    pub(crate) const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }

    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        let boxed = bytes.into_boxed_slice();
        let len = boxed.len();
        Self {
            data: Box::into_raw(boxed).cast::<u8>(),
            len,
        }
    }
}

/// Free a buffer this library handed out. A null `data` is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_buffer_free(buffer: FenriirBuffer) {
    if !buffer.data.is_null() {
        // SAFETY: every non-null buffer came from `FenriirBuffer::from_vec`, which built it out
        // of a boxed slice of exactly `len` bytes.
        drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buffer.data, buffer.len)) });
    }
}

fn write_error(out: *mut FenriirError, error: FenriirError) {
    if !out.is_null() {
        // SAFETY: checked non-null, and the caller promises it points at a writable
        // `FenriirError`.
        unsafe { *out = error };
    }
}

/// Report a failure that has no Rust error behind it, and hand back the value the caller gets.
pub(crate) fn fail<T>(out: *mut FenriirError, error: FenriirError, value: T) -> T {
    #[cfg(feature = "std")]
    remember(alloc::string::String::from(error.name().to_str().unwrap_or("error")));
    write_error(out, error);
    value
}

/// Report a failure caused by `source`, keeping its text for `fenriir_last_error_message`.
pub(crate) fn fail_with<T>(out: *mut FenriirError, error: FenriirError, source: &impl Display, value: T) -> T {
    #[cfg(feature = "std")]
    remember(describe(source));
    #[cfg(not(feature = "std"))]
    let _ = source;
    write_error(out, error);
    value
}

pub(crate) fn succeed(out: *mut FenriirError) {
    write_error(out, FenriirError::Ok);
}

/// Borrow a caller's buffer, or report a null argument.
pub(crate) unsafe fn input<'a>(bytes: *const u8, len: usize, error: *mut FenriirError) -> Option<&'a [u8]> {
    if bytes.is_null() {
        fail(error, FenriirError::NullArgument, ());
        return None;
    }
    // SAFETY: the caller promises `bytes` is valid for `len` bytes.
    Some(unsafe { slice::from_raw_parts(bytes, len) })
}

/// Borrow a caller's buffer where empty is fine: null with a zero length is an empty slice.
pub(crate) unsafe fn optional_input<'a>(bytes: *const u8, len: usize, error: *mut FenriirError) -> Option<&'a [u8]> {
    if bytes.is_null() && len == 0 {
        return Some(&[]);
    }
    unsafe { input(bytes, len, error) }
}

/// Hand a result to the caller: its bytes on success, an empty buffer and the error otherwise.
pub(crate) fn buffer_result<E>(out: *mut FenriirError, result: Result<Vec<u8>, E>) -> FenriirBuffer
where
    E: Display,
    for<'a> FenriirError: From<&'a E>,
{
    match result {
        Ok(bytes) => {
            succeed(out);
            FenriirBuffer::from_vec(bytes)
        }
        Err(err) => fail_with(out, FenriirError::from(&err), &err, FenriirBuffer::empty()),
    }
}

/// Write a borrowed run of bytes into two out-parameters, the way every accessor here does.
pub(crate) fn lend(bytes: &[u8], out_len: *mut usize) -> *const u8 {
    if !out_len.is_null() {
        // SAFETY: checked non-null; the caller promises it is writable.
        unsafe { *out_len = bytes.len() };
    }
    bytes.as_ptr()
}
