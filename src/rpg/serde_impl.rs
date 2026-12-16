//! Serialize Wolf text with the `serde` feature. The built-in models already
//! use [`fixed_strings`] for fixed-length lists. Each field becomes a UTF-8
//! string or a list of bytes if the text is invalid UTF-8.
//!
//! ```
//! use fenriir::rpg::bytes::Bytes;
//!
//! let text = [Bytes::borrowed(b"Name"), Bytes::borrowed(&[255])];
//! assert_eq!(serde_json::to_string(&text)?, r#"["Name",[255]]"#);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod fixed_strings {
    //! Use `#[serde(with)]` on a boxed array of Wolf strings to store it as a list.
    //! [`deserialize`] checks that the input has exactly the declared number of entries.
    //!
    //! ```
    //! use fenriir::rpg::bytes::Bytes;
    //!
    //! #[derive(serde::Deserialize, serde::Serialize)]
    //! struct Labels {
    //!     #[serde(with = "fenriir::rpg::serde_impl::fixed_strings")]
    //!     names: Box<[Bytes<'static>; 2]>,
    //! }
    //!
    //! let labels: Labels = serde_json::from_str(r#"{"names":["Yes","No"]}"#)?;
    //! assert_eq!(labels.names[0].as_str(), Some("Yes"));
    //! # Ok::<(), Box<dyn std::error::Error>>(())
    //! ```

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

        struct ExactStrings(usize);

        impl serde::de::Expected for ExactStrings {
            fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(formatter, "exactly {} strings", self.0)
            }
        }

        let list = Vec::<Bytes<'a>>::deserialize(deserializer)?;
        let len = list.len();

        <Box<[Bytes<'a>; N]>>::try_from(list.into_boxed_slice())
            .map_err(|_| D::Error::invalid_length(len, &ExactStrings(N)))
    }
}
