//! The one serde helper the derives cannot supply on their own.
//!
//! Everything else in the data model serialises through [`Bytes`](crate::rpg::bytes::Bytes),
//! which carries its own impls: text when the bytes are valid UTF-8, a list of numbers when they
//! are not, and either form accepted coming back.
//!
//! A common event holds a **fixed array of exactly 100 strings**, and serde only implements its
//! traits for arrays up to 32 elements. [`fixed_strings`] does that one length by hand.

/// A `Box<[Bytes; N]>`, serialised as an ordinary list.
pub mod fixed_strings {
    use crate::rpg::bytes::Bytes;
    use alloc::{boxed::Box, vec::Vec};
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialise the array as a list.
    ///
    /// # Errors
    ///
    /// Propagates the serializer's own errors.
    pub fn serialize<S: Serializer, const N: usize>(value: &[Bytes<'_>; N], serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;

        let mut seq = serializer.serialize_seq(Some(N))?;
        for item in value {
            seq.serialize_element(item)?;
        }
        seq.end()
    }

    /// Read the list back, which must hold exactly `N` entries.
    ///
    /// # Errors
    ///
    /// The deserializer's own errors, or [`serde::de::Error::invalid_length`] when the list is
    /// not exactly `N` long - the format has no count in front of it, so a short one could not be
    /// written back.
    pub fn deserialize<'de, 'a, D: Deserializer<'de>, const N: usize>(
        deserializer: D,
    ) -> Result<Box<[Bytes<'a>; N]>, D::Error> {
        use serde::de::Error;

        let list = Vec::<Bytes<'a>>::deserialize(deserializer)?;
        let len = list.len();

        <Box<[Bytes<'a>; N]>>::try_from(list.into_boxed_slice())
            .map_err(|_| D::Error::invalid_length(len, &"exactly 100 strings"))
    }
}
