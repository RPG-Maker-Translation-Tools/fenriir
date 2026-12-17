//! Bytes crossing the boundary: library-owned buffers, caller input, and failure reporting.
//!
//! ```c
//! FenriirBuffer raw = fenriir_archive_read(archive, index, &error);
//! if (raw.data) fwrite(raw.data, 1, raw.len, output);
//! fenriir_buffer_free(raw);
//! ```

use crate::error::FenriirError;
#[cfg(feature = "std")]
use crate::error::remember;
use alloc::vec::Vec;
use core::{fmt::Display, mem::ManuallyDrop, ptr, slice};

/// A run of bytes this library allocated.
#[repr(C)]
pub struct FenriirBuffer {
    pub data: *mut u8,
    pub len: usize,
    /// Allocation size, for [`fenriir_buffer_free`]. Leave it as returned.
    pub capacity: usize,
}

impl FenriirBuffer {
    pub(crate) const fn empty() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
            capacity: 0,
        }
    }

    /// Keeps the Vec's own allocation: shrinking it first would copy a buffer that grew by doubling.
    pub(crate) fn from_vec(bytes: Vec<u8>) -> Self {
        let mut bytes = ManuallyDrop::new(bytes);
        Self {
            data: bytes.as_mut_ptr(),
            len: bytes.len(),
            capacity: bytes.capacity(),
        }
    }
}

/// Free a buffer this library handed out. A null `data` is accepted and ignored.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_buffer_free(buffer: FenriirBuffer) {
    if !buffer.data.is_null() {
        // SAFETY: every non-null buffer came from `FenriirBuffer::from_vec`, which split a Vec into
        // exactly these three parts.
        drop(unsafe { Vec::from_raw_parts(buffer.data, buffer.len, buffer.capacity) });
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
pub fn fail<T>(out: *mut FenriirError, error: FenriirError, value: T) -> T {
    #[cfg(feature = "std")]
    remember(&error.name().to_string_lossy());
    write_error(out, error);
    value
}

/// Report a failure caused by `source`, keeping its text for `fenriir_last_error_message`.
pub fn fail_with<T>(out: *mut FenriirError, error: FenriirError, source: &impl Display, value: T) -> T {
    #[cfg(feature = "std")]
    remember(source);
    #[cfg(not(feature = "std"))]
    let _ = source;
    write_error(out, error);
    value
}

pub fn succeed(out: *mut FenriirError) {
    write_error(out, FenriirError::Ok);
}

/// Borrow a caller's buffer, or report a null argument.
pub unsafe fn input<'a>(bytes: *const u8, len: usize, error: *mut FenriirError) -> Option<&'a [u8]> {
    if bytes.is_null() {
        fail(error, FenriirError::NullArgument, ());
        return None;
    }
    // SAFETY: the caller promises `bytes` is valid for `len` bytes.
    Some(unsafe { slice::from_raw_parts(bytes, len) })
}

/// Borrow a caller's buffer where empty is fine: null with a zero length is an empty slice.
pub unsafe fn optional_input<'a>(bytes: *const u8, len: usize, error: *mut FenriirError) -> Option<&'a [u8]> {
    if bytes.is_null() && len == 0 {
        return Some(&[]);
    }
    unsafe { input(bytes, len, error) }
}

/// Hand a result to the caller: its bytes on success, an empty buffer and the error otherwise.
pub fn buffer_result<E>(out: *mut FenriirError, result: Result<Vec<u8>, E>) -> FenriirBuffer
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

/// Lend a borrowed run of bytes: return its pointer and write its length to `out_len`, when non-null.
pub fn lend(bytes: &[u8], out_len: *mut usize) -> *const u8 {
    if !out_len.is_null() {
        // SAFETY: checked non-null; the caller promises it is writable.
        unsafe { *out_len = bytes.len() };
    }
    bytes.as_ptr()
}
