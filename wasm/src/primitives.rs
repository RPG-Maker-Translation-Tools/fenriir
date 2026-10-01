#![allow(
    clippy::missing_const_for_fn,
    reason = "wasm-bindgen exports cannot be const functions."
)]
//! The building blocks, as bytes in and bytes out: DXA's codecs and key derivations, LZ4, the Wolf
//! 2.x file cipher, Wolf's SHA-512, and the three random number generators Wolf uses.

#![allow(
    clippy::float_cmp,
    reason = "Exact equality is required for round trips or generated wasm bindings."
)]
#![allow(
    clippy::missing_errors_doc,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::must_use_candidate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::too_long_first_doc_paragraph,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::use_self,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
use crate::{
    error::{Failure, Result},
    js::integer,
};
use fenriir::{
    crypt::{datadecrypt::v2_0, sha512},
    dxa::{huffman, key, lzss},
    rng::{self, MsvcRand, Mt19937, XorShift32},
    rpg::lz4,
};
use wasm_bindgen::prelude::*;

// ------------------------------------------------------------------------------------ codecs

/// LZSS-compress `src` the way DxLib does. `maxPress` searches harder: slower and smaller, and not
/// what Wolf ships.
#[wasm_bindgen(js_name = lzssEncode)]
pub fn lzss_encode(src: &[u8], max_press: Option<bool>) -> Vec<u8> {
    lzss::encode(src, max_press.unwrap_or(false))
}

/// Decompress a DxLib LZSS stream (with its 9-byte header).
#[wasm_bindgen(js_name = lzssDecode)]
pub fn lzss_decode(src: &[u8]) -> Result<Vec<u8>> {
    Ok(lzss::decode(src)?)
}

/// The size an LZSS stream declares it will decompress to.
#[wasm_bindgen(js_name = lzssDecodedSize)]
pub fn lzss_decoded_size(src: &[u8]) -> Result<usize> {
    Ok(lzss::decoded_size(src)?)
}

/// Huffman-code `src` the way DxLib does.
#[wasm_bindgen(js_name = huffmanEncode)]
pub fn huffman_encode(src: &[u8]) -> Vec<u8> {
    huffman::encode(src)
}

/// Decode a DxLib Huffman stream (with its header).
#[wasm_bindgen(js_name = huffmanDecode)]
pub fn huffman_decode(src: &[u8]) -> Result<Vec<u8>> {
    Ok(huffman::decode(src)?)
}

/// The size a Huffman stream declares it will decode to.
#[wasm_bindgen(js_name = huffmanDecodedSize)]
pub fn huffman_decoded_size(src: &[u8]) -> Result<usize> {
    Ok(huffman::decoded_size(src)?)
}

/// LZ4-compress `src` as one block. With the `lz4-exact` feature (on by default) this reproduces
/// reference `LZ4_compress_default` byte for byte.
#[wasm_bindgen(js_name = lz4Compress)]
pub fn lz4_compress(src: &[u8]) -> Vec<u8> {
    lz4::compress(src)
}

/// The most `lz4Compress` can produce for `len` input bytes.
#[wasm_bindgen(js_name = lz4CompressBound)]
pub fn lz4_compress_bound(len: usize) -> usize {
    lz4::compress_bound(len)
}

// ------------------------------------------------------------------------------------ keys

/// The CRC-32 DxLib uses.
#[wasm_bindgen]
pub fn crc32(data: &[u8]) -> u32 {
    key::crc32(data)
}

/// Derive the 7-byte DXA v7/v8 archive key from a key string.
#[wasm_bindgen(js_name = keyCreateV8)]
pub fn key_create_v8(source: &[u8]) -> Vec<u8> {
    key::create_v8(source).to_vec()
}

/// Derive the 12-byte DXA v1-v6 archive key from a key string.
#[wasm_bindgen(js_name = keyCreateV5)]
pub fn key_create_v5(source: &[u8]) -> Vec<u8> {
    key::create_v5(source).to_vec()
}

/// XOR `data` against a derived key, as though it sat at `position` in the file. XOR is its own
/// inverse. `key` is the derived key, as `keyCreateV8` or `keyCreateV5` returns it.
#[wasm_bindgen(js_name = keyApply)]
pub fn key_apply(data: &[u8], key_bytes: &[u8], position: f64) -> Result<Vec<u8>> {
    if key_bytes.is_empty() {
        return Err(Failure::invalid("the key must not be empty"));
    }

    let mut copy = data.to_vec();
    key::apply(&mut copy, key_bytes, integer(position, "position")?);
    Ok(copy)
}

// ---------------------------------------------------------------------------- Wolf 2.x cipher

fn seeds_of(seeds: &[u8]) -> Result<[u8; 3]> {
    seeds
        .try_into()
        .map_err(|_| Failure::invalid("seeds must be exactly three bytes"))
}

/// Wolf 2.x file obfuscation: three `rand()`-keyed XOR passes, seeded by the three bytes `seeds`.
#[wasm_bindgen(js_name = wolf2Decrypt)]
pub fn wolf2_decrypt(data: &[u8], seeds: &[u8]) -> Result<Vec<u8>> {
    let mut copy = data.to_vec();
    v2_0::decrypt(&mut copy, seeds_of(seeds)?);
    Ok(copy)
}

/// The inverse of `wolf2Decrypt` - which, being three XOR passes, is the same operation.
#[wasm_bindgen(js_name = wolf2Encrypt)]
pub fn wolf2_encrypt(data: &[u8], seeds: &[u8]) -> Result<Vec<u8>> {
    let mut copy = data.to_vec();
    v2_0::encrypt(&mut copy, seeds_of(seeds)?);
    Ok(copy)
}

// ------------------------------------------------------------------------------------ SHA-512

/// Wolf's SHA-512 as eight 64-bit words, in a `BigUint64Array`. This is **not** FIPS 180-4 SHA-512 -
/// it has other initial values and a changed round function, and its digests match no standard
/// tool's. Wolf 3.5's data-file decryption is built on it.
#[wasm_bindgen]
pub fn sha512(data: &[u8]) -> Vec<u64> {
    sha512::hash(data).to_vec()
}

/// Wolf's SHA-512 (see `sha512`) as the 128-character lowercase hex digest its key derivation
/// consumes.
#[wasm_bindgen(js_name = sha512Digest)]
pub fn sha512_digest(data: &[u8]) -> String {
    String::from_utf8_lossy(&sha512::digest(&sha512::hash(data))).into_owned()
}

// ------------------------------------------------------------------------------------- RNGs

/// Which generator an `Rng` is.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RngKind {
    /// The Microsoft CRT's `rand()`.
    Msvc,
    /// MT19937.
    Mt19937,
    /// The xorshift32 the Wolf 3.5 paths use.
    XorShift32,
}

enum Generator {
    Msvc(MsvcRand),
    Mt(Box<Mt19937>),
    Xor(XorShift32),
}

/// One of the random number generators Wolf's ciphers are built on. Call `free()` when done.
#[wasm_bindgen]
pub struct Rng {
    inner: Generator,
}

#[wasm_bindgen]
impl Rng {
    /// Seed a generator.
    #[wasm_bindgen(constructor)]
    pub fn new(kind: RngKind, seed: u32) -> Rng {
        Self {
            inner: match kind {
                RngKind::Msvc => Generator::Msvc(MsvcRand::new(seed)),
                RngKind::Mt19937 => Generator::Mt(Box::new(Mt19937::new(seed))),
                RngKind::XorShift32 => Generator::Xor(XorShift32::new(seed)),
            },
        }
    }

    /// Advance the generator and return its next value. For `RngKind.Msvc` that is `rand()`, a
    /// value in `0..=0x7FFF`.
    #[wasm_bindgen(js_name = next)]
    pub fn next_value(&mut self) -> u32 {
        match &mut self.inner {
            Generator::Msvc(rand) => rand.next(),
            Generator::Mt(mt) => mt.next(),
            Generator::Xor(xor) => xor.next(),
        }
    }

    /// For an MSVC generator: `rand()` truncated to a byte. Throws for any other kind.
    #[wasm_bindgen(js_name = nextU8)]
    pub fn next_u8(&mut self) -> Result<u8> {
        match &mut self.inner {
            Generator::Msvc(rand) => Ok(rand.next_u8()),
            _ => Err(Failure::invalid("only an MSVC generator has this form")),
        }
    }

    /// For an MSVC generator: `rand() >> 12`, the form the Wolf 2.x file obfuscation XORs with.
    /// Throws for any other kind.
    #[wasm_bindgen(js_name = nextShr12)]
    pub fn next_shr12(&mut self) -> Result<u8> {
        match &mut self.inner {
            Generator::Msvc(rand) => Ok(rand.next_shr12()),
            _ => Err(Failure::invalid("only an MSVC generator has this form")),
        }
    }
}

/// Scramble three header bytes into an MT19937 seed.
#[wasm_bindgen(js_name = genMtSeed)]
pub fn gen_mt_seed(seeds: &[u8]) -> Result<u32> {
    Ok(rng::gen_mt_seed(seeds_of(seeds)?))
}
