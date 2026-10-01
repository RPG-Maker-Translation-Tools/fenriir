//! Writing archives: building one from scratch, or from an opened archive with changes.

use crate::{
    archive::generation_from,
    buffer::{FenriirBuffer, buffer_result, fail, fail_with, input, succeed},
    error::FenriirError,
};
use alloc::boxed::Box;
use core::ptr;
use fenriir_core::dxa::builder::{Builder, Options};

/// An archive being assembled. Consumed by
/// [`fenriir_builder_finish`].
pub struct FenriirBuilder {
    // `Builder`'s configuration methods take `self`, so it is moved out and back in around each
    // call. It is only ever `None` inside one of those calls.
    inner: Option<Builder>,
}

impl FenriirBuilder {
    pub(crate) fn boxed(builder: Builder) -> *mut Self {
        Box::into_raw(Box::new(Self { inner: Some(builder) }))
    }

    fn update(&mut self, change: impl FnOnce(Builder) -> Builder) {
        if let Some(builder) = self.inner.take() {
            self.inner = Some(change(builder));
        }
    }
}

/// The compression knobs a build runs with.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FenriirEncodeOptions {
    /// LZ-compress files when it makes them smaller.
    pub press: bool,
    /// Search harder for LZ matches: slower and smaller, and not what Wolf ships.
    pub max_press: bool,
    /// Huffman-code every file, not only the ones it helps.
    pub always_huffman: bool,
    /// Files at least this many KB are Huffman-coded. DXA v8 only.
    pub huffman_encode_kb: u8,
    /// Leave the files unencrypted.
    pub no_key: bool,
}

impl From<Options> for FenriirEncodeOptions {
    fn from(options: Options) -> Self {
        Self {
            press: options.press,
            max_press: options.max_press,
            always_huffman: options.always_huffman,
            huffman_encode_kb: options.huffman_encode_kb,
            no_key: options.no_key,
        }
    }
}

impl From<FenriirEncodeOptions> for Options {
    fn from(options: FenriirEncodeOptions) -> Self {
        Self {
            press: options.press,
            max_press: options.max_press,
            always_huffman: options.always_huffman,
            huffman_encode_kb: options.huffman_encode_kb,
            no_key: options.no_key,
        }
    }
}

/// Fill `out` with exactly the options Wolf's own packer uses - the default for a new builder.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_options_wolf(out: *mut FenriirEncodeOptions) {
    if !out.is_null() {
        // SAFETY: checked non-null; the caller promises it is writable.
        unsafe { out.write(Options::wolf().into()) };
    }
}

/// An empty archive of the given generation, packing the way Wolf does.
///
/// Returns null for an unknown generation.
///
/// `generation` is a `FenriirGeneration` value, taken as an `int32_t` so that an unknown one is
/// an error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
#[allow(
    clippy::option_if_let_else,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
pub unsafe extern "C" fn fenriir_builder_new(generation: i32, error: *mut FenriirError) -> *mut FenriirBuilder {
    match generation_from(generation) {
        Some(generation) => {
            succeed(error);
            FenriirBuilder::boxed(Builder::new(generation))
        }
        None => fail(error, FenriirError::InvalidArgument, ptr::null_mut()),
    }
}

/// Free a builder that was not finished. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_free(builder: *mut FenriirBuilder) {
    if !builder.is_null() {
        // SAFETY: the caller promises this came from `fenriir_builder_new` or
        // `fenriir_archive_rebuild` and has not been freed or finished.
        drop(unsafe { Box::from_raw(builder) });
    }
}

/// Set the archive key string. Truncated at its first NUL and at 63 bytes, as DxLib does.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_set_key(
    builder: *mut FenriirBuilder,
    key: *const u8,
    key_len: usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: the caller promises a valid pointer or null, which `as_mut` handles.
    let Some(builder) = (unsafe { builder.as_mut() }) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let Some(key) = (unsafe { input(key, key_len, error) }) else {
        return false;
    };

    builder.update(|inner| inner.key(key));
    succeed(error);
    true
}

/// Set Wolf's crypt version, which goes in the high half of the header flags. 0 packs without
/// Wolf's whole-archive cipher.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_set_crypt_version(builder: *mut FenriirBuilder, version: u16) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(builder) = (unsafe { builder.as_mut() }) else {
        return false;
    };
    builder.update(|inner| inner.crypt_version(version));
    true
}

/// Set the compression options.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_set_options(
    builder: *mut FenriirBuilder,
    options: *const FenriirEncodeOptions,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`, and likewise for the const pointer.
    let (Some(builder), Some(options)) = (unsafe { builder.as_mut() }, unsafe { options.as_ref() }) else {
        return false;
    };
    builder.update(|inner| inner.options((*options).into()));
    true
}

/// Fill `out` with the options currently in force.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_get_options(
    builder: *const FenriirBuilder,
    out: *mut FenriirEncodeOptions,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_ref() }).and_then(|builder| builder.inner.as_ref()) else {
        return false;
    };
    if out.is_null() {
        return false;
    }
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe { out.write(inner.encode_options().into()) };
    true
}

/// Put `data` at `path`, creating directories along the way. `path` is `/`- or `\`-separated raw
/// bytes in the archive's code page.
///
/// An existing file there is replaced as [`fenriir_builder_replace`] does it. Returns false, with
/// [`FenriirError::InvalidArgument`], for a path that is empty or too deep, runs through a file, or
/// names a directory.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_insert(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    data: *const u8,
    data_len: usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_mut() }).and_then(|builder| builder.inner.as_mut()) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let (Some(path), Some(data)) = (unsafe { input(path, path_len, error) }, unsafe {
        crate::buffer::optional_input(data, data_len, error)
    }) else {
        return false;
    };

    match inner.insert(path, data.to_vec()) {
        Ok(()) => {
            succeed(error);
            true
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, false),
    }
}

/// Replace the contents of an existing file, keeping everything else about it. Returns false, with
/// [`FenriirError::OutOfRange`], when the path is not in the archive.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_replace(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    data: *const u8,
    data_len: usize,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_mut() }).and_then(|builder| builder.inner.as_mut()) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let (Some(path), Some(data)) = (unsafe { input(path, path_len, error) }, unsafe {
        crate::buffer::optional_input(data, data_len, error)
    }) else {
        return false;
    };

    if !inner.replace(path, data.to_vec()) {
        return fail(error, FenriirError::OutOfRange, false);
    }
    succeed(error);
    true
}

/// Set the Win32 attributes and the three `FILETIME`s (creation, access, write) of a file or
/// directory already in the archive. `times` points at three `uint64_t`s. Returns false when the
/// path is not found.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_set_entry_meta(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    attributes: u64,
    times: *const u64,
    error: *mut FenriirError,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_mut() }).and_then(|builder| builder.inner.as_mut()) else {
        return fail(error, FenriirError::NullArgument, false);
    };
    let Some(path) = (unsafe { input(path, path_len, error) }) else {
        return false;
    };
    if times.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }
    // SAFETY: the caller promises `times` points at three readable `uint64_t`s.
    let times = unsafe { [*times, *times.add(1), *times.add(2)] };

    match inner.node_mut(path) {
        Some(node) => node.set_meta(attributes, times),
        None => return fail(error, FenriirError::OutOfRange, false),
    }
    succeed(error);
    true
}

/// Lay the whole archive out and return its bytes. **Consumes the builder**: the handle is freed
/// whether or not this succeeds, and must not be used or freed again.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
#[allow(
    clippy::option_if_let_else,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
pub unsafe extern "C" fn fenriir_builder_finish(
    builder: *mut FenriirBuilder,
    error: *mut FenriirError,
) -> FenriirBuffer {
    if builder.is_null() {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    }

    // SAFETY: the caller promises this came from `fenriir_builder_new` or
    // `fenriir_archive_rebuild` and has not been freed; ownership is taken here.
    let builder = unsafe { Box::from_raw(builder) };
    match builder.inner {
        Some(inner) => buffer_result(error, inner.finish()),
        None => fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty()),
    }
}
