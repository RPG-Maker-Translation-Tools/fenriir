//! The building blocks, as bytes in and bytes out: DXA's codecs and key derivations, LZ4, the
//! Wolf 2.x file cipher, Wolf's SHA-512, and the three random number generators Wolf uses.

use crate::{
    buffer::{FenriirBuffer, buffer_result, fail, input, optional_input, succeed},
    error::FenriirError,
};
use alloc::{boxed::Box, vec::Vec};
use fenriir_core::{
    crypt::{datadecrypt::v2_0, sha512},
    dxa::{huffman, key, lzss},
    rng::{self, MsvcRand, Mt19937, XorShift32},
    rpg::lz4,
};

/// Hand a result that cannot fail to the caller.
fn bytes_out(error: *mut FenriirError, bytes: Vec<u8>) -> FenriirBuffer {
    succeed(error);
    FenriirBuffer::from_vec(bytes)
}

// ------------------------------------------------------------------------------------ codecs

/// LZSS-compress `src` the way DxLib does. `max_press` searches harder: slower and smaller, and not
/// what Wolf ships.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_lzss_encode(
    src: *const u8,
    len: usize,
    max_press: bool,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(src) = (unsafe { optional_input(src, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, lzss::encode(src, max_press))
}

/// Decompress a DxLib LZSS stream (with its 9-byte header). Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_lzss_decode(src: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(src) = (unsafe { input(src, len, error) }) else {
        return FenriirBuffer::empty();
    };
    buffer_result(error, lzss::decode(src))
}

/// The size an LZSS stream declares it will decompress to. Returns false when the header does not
/// fit.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_lzss_decoded_size(
    src: *const u8,
    len: usize,
    out: *mut usize,
    error: *mut FenriirError,
) -> bool {
    let Some(src) = (unsafe { input(src, len, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    match lzss::decoded_size(src) {
        Ok(size) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { *out = size };
            succeed(error);
            true
        }
        Err(err) => crate::buffer::fail_with(error, FenriirError::from(&err), &err, false),
    }
}

/// Huffman-code `src` the way DxLib does. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_huffman_encode(src: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(src) = (unsafe { optional_input(src, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, huffman::encode(src))
}

/// Decode a DxLib Huffman stream (with its header). Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_huffman_decode(src: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(src) = (unsafe { input(src, len, error) }) else {
        return FenriirBuffer::empty();
    };
    buffer_result(error, huffman::decode(src))
}

/// The size a Huffman stream declares it will decode to. Returns false when the header does not
/// fit.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_huffman_decoded_size(
    src: *const u8,
    len: usize,
    out: *mut usize,
    error: *mut FenriirError,
) -> bool {
    let Some(src) = (unsafe { input(src, len, error) }) else {
        return false;
    };
    if out.is_null() {
        return fail(error, FenriirError::NullArgument, false);
    }

    match huffman::decoded_size(src) {
        Ok(size) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { *out = size };
            succeed(error);
            true
        }
        Err(err) => crate::buffer::fail_with(error, FenriirError::from(&err), &err, false),
    }
}

/// LZ4-compress `src` as one block. With the `lz4-exact` feature (on by default) this reproduces
/// reference `LZ4_compress_default` byte for byte. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_lz4_compress(src: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(src) = (unsafe { optional_input(src, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, lz4::compress(src))
}

/// The most [`fenriir_lz4_compress`] can produce for `len` input bytes.
#[unsafe(no_mangle)]
pub const extern "C" fn fenriir_lz4_compress_bound(len: usize) -> usize {
    lz4::compress_bound(len)
}

// ------------------------------------------------------------------------------------ keys

/// The CRC-32 DxLib uses.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_crc32(data: *const u8, len: usize) -> u32 {
    if data.is_null() {
        return key::crc32(&[]);
    }
    // SAFETY: the caller promises `data` is valid for `len` bytes.
    key::crc32(unsafe { core::slice::from_raw_parts(data, len) })
}

/// Derive the 7-byte DXA v7/v8 archive key from a key string. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_key_create_v8(
    source: *const u8,
    len: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(source) = (unsafe { optional_input(source, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, key::create_v8(source).to_vec())
}

/// Derive the 12-byte DXA v1-v6 archive key from a key string. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_key_create_v5(
    source: *const u8,
    len: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(source) = (unsafe { optional_input(source, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, key::create_v5(source).to_vec())
}

/// XOR `data` against a derived key, as though it sat at `position` in the file. XOR is its own
/// inverse.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_key_apply(
    data: *const u8,
    len: usize,
    key_bytes: *const u8,
    key_len: usize,
    position: u64,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let (Some(data), Some(key_bytes)) = (unsafe { optional_input(data, len, error) }, unsafe {
        input(key_bytes, key_len, error)
    }) else {
        return FenriirBuffer::empty();
    };

    if key_bytes.is_empty() {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    }

    let mut copy = data.to_vec();
    key::apply(&mut copy, key_bytes, position);
    bytes_out(error, copy)
}

// ---------------------------------------------------------------------------- Wolf 2.x cipher

fn wolf2(
    data: *const u8,
    len: usize,
    seeds: *const u8,
    error: *mut FenriirError,
    run: fn(&mut [u8], [u8; 3]),
) -> FenriirBuffer {
    let Some(data) = (unsafe { optional_input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };
    if seeds.is_null() {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    }

    // SAFETY: the caller promises `seeds` points at three readable bytes.
    let seeds = unsafe { [*seeds, *seeds.add(1), *seeds.add(2)] };
    let mut copy = data.to_vec();
    run(&mut copy, seeds);
    bytes_out(error, copy)
}

/// Wolf 2.x file obfuscation: three `rand()`-keyed XOR passes, seeded by the three bytes `seeds`
/// points at.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolf2_decrypt(
    data: *const u8,
    len: usize,
    seeds: *const u8,
    error: *mut FenriirError,
) -> FenriirBuffer {
    wolf2(data, len, seeds, error, v2_0::decrypt)
}

/// The inverse of [`fenriir_wolf2_decrypt`] - which, being three XOR passes, is the same operation.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_wolf2_encrypt(
    data: *const u8,
    len: usize,
    seeds: *const u8,
    error: *mut FenriirError,
) -> FenriirBuffer {
    wolf2(data, len, seeds, error, v2_0::encrypt)
}

// ------------------------------------------------------------------------------------ SHA-512

/// Wolf's SHA-512 as eight 64-bit words, written to `out`. This is **not** FIPS 180-4 SHA-512 - it
/// has other initial values and a changed round function, and its digests match no standard tool's.
/// Wolf 3.5's data-file decryption is built on it.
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
pub unsafe extern "C" fn fenriir_sha512_hash(data: *const u8, len: usize, out: *mut u64) -> bool {
    if out.is_null() {
        return false;
    }
    let data = if data.is_null() {
        &[]
    } else {
        // SAFETY: the caller promises `data` is valid for `len` bytes.
        unsafe { core::slice::from_raw_parts(data, len) }
    };

    // SAFETY: checked non-null; the caller promises it is writable for eight `uint64_t`s.
    unsafe { out.cast::<[u64; 8]>().write(sha512::hash(data)) };
    true
}

/// Wolf's SHA-512 (see [`fenriir_sha512_hash`]) as the 128-byte lowercase hex digest its key
/// derivation consumes. Free the result with
/// [`fenriir_buffer_free`](crate::buffer::fenriir_buffer_free).
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_sha512_digest(data: *const u8, len: usize, error: *mut FenriirError) -> FenriirBuffer {
    let Some(data) = (unsafe { optional_input(data, len, error) }) else {
        return FenriirBuffer::empty();
    };
    bytes_out(error, sha512::digest(&sha512::hash(data)).to_vec())
}

// ------------------------------------------------------------------------------------- RNGs

/// Which generator a [`FenriirRng`] is.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirRngKind {
    /// The Microsoft CRT's `rand()`.
    Msvc = 0,
    /// MT19937.
    Mt19937 = 1,
    /// The xorshift32 the Wolf 3.5 paths use.
    Xorshift32 = 2,
}

enum Rng {
    Msvc(MsvcRand),
    Mt(Box<Mt19937>),
    Xor(XorShift32),
}

/// One of the random number generators Wolf's ciphers are built on. Free it with
/// [`fenriir_rng_free`].
pub struct FenriirRng {
    inner: Rng,
}

/// Seed a generator. Returns null for an unknown kind.
///
/// `kind` is a `FenriirRngKind` value, taken as an `int32_t` so that an unknown one is an error
/// rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_rng_new(kind: i32, seed: u32, error: *mut FenriirError) -> *mut FenriirRng {
    let inner = match kind {
        0 => Rng::Msvc(MsvcRand::new(seed)),
        1 => Rng::Mt(Box::new(Mt19937::new(seed))),
        2 => Rng::Xor(XorShift32::new(seed)),
        _ => return fail(error, FenriirError::InvalidArgument, core::ptr::null_mut()),
    };

    succeed(error);
    Box::into_raw(Box::new(FenriirRng { inner }))
}

/// Free a generator. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_rng_free(rng: *mut FenriirRng) {
    if !rng.is_null() {
        // SAFETY: the caller promises this came from `fenriir_rng_new` and has not been freed.
        drop(unsafe { Box::from_raw(rng) });
    }
}

/// Advance the generator and write its next value to `out`. For [`FenriirRngKind::Msvc`] that is
/// `rand()`, a value in `0..=0x7FFF`. Returns false for a null argument.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_rng_next(rng: *mut FenriirRng, out: *mut u32) -> bool {
    // SAFETY: the caller promises a valid pointer or null, which `as_mut` handles.
    let Some(rng) = (unsafe { rng.as_mut() }) else {
        return false;
    };
    if out.is_null() {
        return false;
    }

    let value = match &mut rng.inner {
        Rng::Msvc(rand) => rand.next(),
        Rng::Mt(mt) => mt.next(),
        Rng::Xor(xor) => xor.next(),
    };
    // SAFETY: checked non-null; the caller promises it is writable.
    unsafe { *out = value };
    true
}

/// For an MSVC generator: `rand()` truncated to a byte. Returns false for any other kind or a null
/// argument.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_rng_next_u8(rng: *mut FenriirRng, out: *mut u8) -> bool {
    // SAFETY: as `fenriir_rng_next`.
    match (unsafe { rng.as_mut() }, out.is_null()) {
        (Some(FenriirRng { inner: Rng::Msvc(rand) }), false) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { *out = rand.next_u8() };
            true
        }
        _ => false,
    }
}

/// For an MSVC generator: `rand() >> 12`, the form the Wolf 2.x file obfuscation XORs with. Returns
/// false for any other kind or a null argument.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_rng_next_shr12(rng: *mut FenriirRng, out: *mut u8) -> bool {
    // SAFETY: as `fenriir_rng_next`.
    match (unsafe { rng.as_mut() }, out.is_null()) {
        (Some(FenriirRng { inner: Rng::Msvc(rand) }), false) => {
            // SAFETY: checked non-null; the caller promises it is writable.
            unsafe { *out = rand.next_shr12() };
            true
        }
        _ => false,
    }
}

/// Scramble three header bytes into an MT19937 seed. `seeds` points at three readable bytes.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub const unsafe extern "C" fn fenriir_gen_mt_seed(seeds: *const u8) -> u32 {
    if seeds.is_null() {
        return 0;
    }
    // SAFETY: the caller promises `seeds` points at three readable bytes.
    rng::gen_mt_seed(unsafe { [*seeds, *seeds.add(1), *seeds.add(2)] })
}
