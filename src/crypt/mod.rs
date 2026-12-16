//! Use Wolf's ciphers directly when you already have the inputs for a specific format.
//!
//! For whole files, start with [`crate::dxa::detect::open`] or
//! [`crate::rpg::coder::Decoded::load`]. For a Wolf 2.x payload with known seeds, use
//! [`datadecrypt::v2_0`] in place.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::crypt::datadecrypt::v2_0;
//!
//! let mut data = *b"example";
//! let seeds = [12, 34, 56];
//! v2_0::encrypt(&mut data, seeds);
//! v2_0::decrypt(&mut data, seeds);
//! assert_eq!(&data, b"example");
//! ```

pub mod aes;
pub mod chacha20;
pub mod customrng;
pub mod datadecrypt;
pub mod dxarckey;
pub mod keystream;
pub mod protkey;
pub mod sha512;

/// Whether a crypt version uses the "v3.5" variants of the key schedule, keystream and address
/// scrambling.
///
/// The range is `[350, 1000) ∪ [1020, ∞)` - not a simple threshold, because Wolf Pro's version
/// numbers start at 1000 and only its later builds adopted the v3.5 changes.
#[must_use]
#[inline]
pub const fn is_v35(crypt_version: u16) -> bool {
    (crypt_version >= 0x15E && crypt_version < 0x3E8) || crypt_version >= 0x3FC
}

/// A derived key, sized for the longest one any derivation can produce.
///
/// Keys here are short and bounded - a Wolf Pro archive key is at most a 255-byte body, a NUL and
/// four trailing bytes - so they are returned by value in a fixed buffer rather than a `Vec`,
/// which is what keeps every derivation usable with no allocator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyBuf {
    bytes: [u8; Self::CAPACITY],
    len: usize,
}

impl KeyBuf {
    /// The largest key any derivation in this module produces.
    pub const CAPACITY: usize = 260;

    /// An empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; Self::CAPACITY],
            len: 0,
        }
    }

    /// Append a byte. Silently drops anything past [`KeyBuf::CAPACITY`], which no caller reaches.
    #[inline]
    pub const fn push(&mut self, byte: u8) {
        if self.len < Self::CAPACITY {
            self.bytes[self.len] = byte;
            self.len += 1;
        }
    }

    /// The bytes written so far.
    #[must_use]
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// How many bytes are in the key.
    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the derivation produced nothing.
    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for KeyBuf {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl core::ops::Deref for KeyBuf {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}
