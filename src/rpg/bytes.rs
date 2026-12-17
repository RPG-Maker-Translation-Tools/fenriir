//! Read and replace text in its original encoding.
//!
//! [`Bytes::as_str`] checks UTF-8. For Shift-JIS, decode [`Bytes::as_slice`] with the game's
//! code page. Use [`Bytes::borrowed`] for literals and [`Bytes::owned`] for generated text.
//!
//! ```
//! use fenriir::rpg::bytes::Bytes;
//!
//! let title = Bytes::borrowed(b"Opening");
//! assert_eq!(title.as_str(), Some("Opening"));
//! let name = Bytes::owned(format!("Map {}", 3).into_bytes());
//! assert_eq!(name.as_slice(), b"Map 3");
//! ```

use alloc::{borrow::Cow, vec::Vec};
use core::{fmt, ops::Deref};

/// A run of raw bytes, borrowed from the file it was parsed out of or owned.
#[derive(Clone, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Bytes<'a>(Cow<'a, [u8]>);

impl<'a> Bytes<'a> {
    /// Borrow an existing run.
    #[must_use]
    pub const fn borrowed(bytes: &'a [u8]) -> Self {
        Self(Cow::Borrowed(bytes))
    }

    /// Take ownership of a run.
    #[must_use]
    pub const fn owned(bytes: Vec<u8>) -> Self {
        Self(Cow::Owned(bytes))
    }

    /// The bytes themselves.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The bytes as text, if they happen to be valid UTF-8.
    ///
    /// A Wolf 3.x game's text always is; a 2.x game's rarely will be, and wants `encoding_rs` or
    /// similar with the code page the archive declared.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }

    /// The bytes without the ASCII control characters Wolf 3.5 Pro salts a description with. Line
    /// breaks stay. UberWolf's `FixPro35Description`.
    #[must_use]
    pub(crate) fn without_pro35_salt(&self) -> Bytes<'static> {
        let kept = self.iter().copied().filter(|b| *b >= 0x20 || *b == 0x0A || *b == 0x0D);
        Bytes::owned(kept.collect())
    }

    /// Copy anything still borrowed, so the result outlives the buffer it was parsed from.
    #[must_use]
    pub fn into_owned(self) -> Bytes<'static> {
        Bytes(Cow::Owned(self.0.into_owned()))
    }
}

impl Deref for Bytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Bytes<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a [u8]> for Bytes<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::borrowed(bytes)
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for Bytes<'a> {
    fn from(bytes: &'a [u8; N]) -> Self {
        Self::borrowed(bytes)
    }
}

impl From<Vec<u8>> for Bytes<'_> {
    fn from(bytes: Vec<u8>) -> Self {
        Self::owned(bytes)
    }
}

impl PartialEq<[u8]> for Bytes<'_> {
    fn eq(&self, other: &[u8]) -> bool {
        *self.0 == *other
    }
}

impl PartialEq<&[u8]> for Bytes<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        *self.0 == **other
    }
}

/// Show the text when it is UTF-8, and the raw bytes when it is not.
impl fmt::Debug for Bytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_str() {
            Some(text) => fmt::Debug::fmt(text, f),
            None => fmt::Debug::fmt(&self.0, f),
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Bytes<'_> {
    #[allow(clippy::single_match_else)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;

        match self.as_str() {
            Some(text) => serializer.serialize_str(text),
            None => {
                let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
                for byte in self.0.iter() {
                    seq.serialize_element(byte)?;
                }
                seq.end()
            }
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Bytes<'_> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{SeqAccess, Visitor};

        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = Bytes<'static>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string or a list of byte values")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(Bytes::owned(value.as_bytes().to_vec()))
            }

            fn visit_bytes<E>(self, value: &[u8]) -> Result<Self::Value, E> {
                Ok(Bytes::owned(value.to_vec()))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // The hint comes from the input, so it is capped rather than trusted.
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(Bytes::owned(out))
            }
        }

        // Always owning, never borrowing out of the deserializer's input. Borrowing would tie the
        // result's lifetime to the input, and then `Map<'static>` - what a binding needs when it
        // has no buffer to point at - would stop being deserializable at all.
        deserializer.deserialize_any(BytesVisitor)
    }
}
