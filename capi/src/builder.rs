//! Writing archives: building one from scratch, or from an opened archive with changes.
//!
//! ```c
//! FenriirBuilder* builder = fenriir_archive_rebuild(archive, &error);
//! if (builder) {
//!     FenriirBuffer bytes = fenriir_builder_finish(builder, &error);
//!     fenriir_buffer_free(bytes);
//! }
//! ```

use crate::{
    archive::generation_from,
    buffer::{FenriirBuffer, buffer_result, fail, fail_with, input, optional_input, succeed},
    error::FenriirError,
};
use alloc::boxed::Box;
use core::ptr;
use fenriir_core::dxa::{
    builder::{Builder, Options},
    header::Generation,
};

/// An archive being assembled. Consumed by
/// [`fenriir_builder_finish`].
pub struct FenriirBuilder {
    inner: Builder,
}

impl FenriirBuilder {
    pub(crate) fn boxed(builder: Builder) -> *mut Self {
        Box::into_raw(Box::new(Self { inner: builder }))
    }

    fn update(&mut self, change: impl FnOnce(Builder) -> Builder) {
        // The setters take `self`, so an empty builder stands in while one runs.
        let builder = core::mem::replace(&mut self.inner, Builder::new(Generation::V8));
        self.inner = change(builder);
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
#[unsafe(no_mangle)]
#[allow(clippy::option_if_let_else)]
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_free(builder: *mut FenriirBuilder) {
    if !builder.is_null() {
        // SAFETY: the caller promises this came from `fenriir_builder_new` or
        // `fenriir_archive_rebuild` and has not been freed or finished.
        drop(unsafe { Box::from_raw(builder) });
    }
}

/// Set the archive key string. Truncated at its first NUL and at 63 bytes, as DxLib does.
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_get_options(
    builder: *const FenriirBuilder,
    out: *mut FenriirEncodeOptions,
) -> bool {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_ref() }).map(|builder| &builder.inner) else {
        return false;
    };
    if out.is_null() {
        return false;
    }
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe { out.write(inner.encode_options().into()) };
    true
}

/// The builder, path and contents of `fenriir_builder_insert` and `fenriir_builder_replace`.
unsafe fn write_args<'a>(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    data: *const u8,
    data_len: usize,
    error: *mut FenriirError,
) -> Option<(&'a mut Builder, &'a [u8], &'a [u8])> {
    // SAFETY: as `fenriir_builder_set_key`.
    let Some(inner) = (unsafe { builder.as_mut() }).map(|builder| &mut builder.inner) else {
        return fail(error, FenriirError::NullArgument, None);
    };
    let path = unsafe { input(path, path_len, error) }?;
    let data = unsafe { optional_input(data, data_len, error) }?;
    Some((inner, path, data))
}

/// Put `data` at `path`, creating directories along the way. `path` is `/`- or `\`-separated raw
/// bytes in the archive's code page.
///
/// An existing file there is replaced as [`fenriir_builder_replace`] does it. Returns false, with
/// [`FenriirError::InvalidArgument`], for a path that is empty or too deep, runs through a file, or
/// names a directory.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_insert(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    data: *const u8,
    data_len: usize,
    error: *mut FenriirError,
) -> bool {
    let Some((inner, path, data)) = (unsafe { write_args(builder, path, path_len, data, data_len, error) }) else {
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_builder_replace(
    builder: *mut FenriirBuilder,
    path: *const u8,
    path_len: usize,
    data: *const u8,
    data_len: usize,
    error: *mut FenriirError,
) -> bool {
    let Some((inner, path, data)) = (unsafe { write_args(builder, path, path_len, data, data_len, error) }) else {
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
    let Some(inner) = (unsafe { builder.as_mut() }).map(|builder| &mut builder.inner) else {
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
#[unsafe(no_mangle)]
#[allow(clippy::option_if_let_else)]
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
    buffer_result(error, builder.inner.finish())
}
