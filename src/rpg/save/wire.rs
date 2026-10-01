//! How the pieces of a save are read and written, once for both directions.
//!
//! A save is a long run of numbers, strings and counted lists whose layout depends on the file
//! version the save declares. Every piece implements [`Wire`], and `wire_struct!` builds a
//! record out of a field list with the version each field first appears in - the same table a
//! reader and a writer would otherwise each spell out.

use crate::{
    error::WolfError,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Sink},
    },
};
use alloc::vec::Vec;

/// A value with a place in the save format.
pub trait Wire: Sized {
    /// Read one from `cursor`, in the layout the save's file `version` has.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] when the data ends early and [`WolfError::Malformed`] for a count
    /// that cannot be one.
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError>;

    /// Write it back in the same layout.
    fn write(&self, sink: &mut Sink, version: u16);

    /// Check that [`Wire::write`] gives something [`Wire::read`] accepts, with nothing cut off.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first thing that does not fit the format.
    fn validate(&self, _version: u16) -> Result<(), WolfError> {
        Ok(())
    }
}

macro_rules! scalar {
    ($($ty:ty => $read:ident, $write:ident, $cast:ty);* $(;)?) => {$(
        impl Wire for $ty {
            fn read(cursor: &mut Cursor<'_>, _version: u16) -> Result<Self, WolfError> {
                cursor.$read().map(|value| value as $ty)
            }

            fn write(&self, sink: &mut Sink, _version: u16) {
                sink.$write(*self as $cast);
            }
        }
    )*};
}

scalar! {
    u8 => u8, u8, u8;
    u16 => u16, u16, u16;
    u32 => u32, u32, u32;
    u64 => u64, u64, u64;
    i32 => u32, u32, u32;
}

/// A run of numbers with a length the format fixes.
impl<T: Wire + Copy + Default, const N: usize> Wire for [T; N] {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let mut out = [T::default(); N];
        for slot in &mut out {
            *slot = T::read(cursor, version)?;
        }
        Ok(out)
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        for value in self {
            value.write(sink, version);
        }
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        self.iter().try_for_each(|value| value.validate(version))
    }
}

/// `N` raw bytes, for the one fixed-size table in a save that is not a list of numbers.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize), serde(transparent))]
pub struct Block<const N: usize>(pub Vec<u8>);

impl<const N: usize> Default for Block<N> {
    fn default() -> Self {
        Self(alloc::vec![0; N])
    }
}

impl<const N: usize> Wire for Block<N> {
    fn read(cursor: &mut Cursor<'_>, _version: u16) -> Result<Self, WolfError> {
        Ok(Self(cursor.bytes(N)?.to_vec()))
    }

    fn write(&self, sink: &mut Sink, _version: u16) {
        // A block that was resized is cut or zero-padded back to `N`, so the file stays aligned.
        let kept = self.0.len().min(N);
        sink.bytes(&self.0[..kept]);
        sink.bytes(&alloc::vec![0; N - kept]);
    }

    fn validate(&self, _version: u16) -> Result<(), WolfError> {
        WolfError::require(self.0.len() == N, "save: a fixed-size block has the wrong length")
    }
}

macro_rules! text {
    ($($(#[$meta:meta])* $name:ident($count:ident));* $(;)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Debug, Default, Eq, PartialEq)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize), serde(transparent))]
        pub struct $name(pub Bytes<'static>);

        impl $name {
            /// The text without the NUL that ends it, if it has one.
            #[must_use]
            pub fn text(&self) -> &[u8] {
                self.0.strip_suffix(&[0]).unwrap_or(&self.0)
            }

            /// Set the text, adding the NUL the format counts in the length.
            pub fn set_text(&mut self, text: &[u8]) {
                let mut raw = Vec::with_capacity(text.len() + 1);
                raw.extend_from_slice(text);
                raw.push(0);
                self.0 = Bytes::owned(raw);
            }
        }

        impl Wire for $name {
            fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
                let len = <$count as Wire>::read(cursor, version)? as usize;
                Ok(Self(Bytes::owned(cursor.bytes(len)?.to_vec())))
            }

            fn write(&self, sink: &mut Sink, _version: u16) {
                let kept = self.0.len().min(<$count>::MAX as usize);
                sink.$count(kept as $count);
                sink.bytes(&self.0[..kept]);
            }

            fn validate(&self, _version: u16) -> Result<(), WolfError> {
                WolfError::require(
                    <$count>::try_from(self.0.len()).is_ok(),
                    "save: a text is too long for its length field",
                )
            }
        }
    )*};
}

text! {
    /// Bytes behind a `u16` length that counts the trailing NUL. Shift-JIS or UTF-8, as the
    /// save's header says.
    Text16(u16);
    /// The same behind a `u32` length.
    Text32(u32);
}

macro_rules! list {
    ($($(#[$meta:meta])* $name:ident($count:ident, $signed:expr));* $(;)?) => {$(
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, PartialEq)]
        #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize), serde(transparent))]
        pub struct $name<T>(pub Vec<T>);

        impl<T> Default for $name<T> {
            fn default() -> Self {
                Self(Vec::new())
            }
        }

        impl<T: Wire> Wire for $name<T> {
            fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
                let count = <$count as Wire>::read(cursor, version)?;
                // The game treats a count with the sign bit set as an empty list but keeps it in
                // the file; a list here has nowhere to keep it, so such a save is refused rather
                // than rewritten differently.
                if $signed && count >> (<$count>::BITS - 1) != 0 {
                    return Err(WolfError::Malformed {
                        what: "negative count",
                        offset: cursor.offset() as u32,
                    });
                }

                // Never trust a count for an allocation.
                let mut items = Vec::with_capacity(cursor.capacity_for::<T>(count as usize));
                for _ in 0..count {
                    items.push(T::read(cursor, version)?);
                }
                Ok(Self(items))
            }

            fn write(&self, sink: &mut Sink, version: u16) {
                // More items than the count can say are dropped, so the file stays consistent.
                let kept = self.0.len().min(<$count>::MAX as usize);
                sink.$count(kept as $count);
                for item in &self.0[..kept] {
                    item.write(sink, version);
                }
            }

            fn validate(&self, version: u16) -> Result<(), WolfError> {
                // A signed count has one bit less.
                WolfError::require(
                    self.0.len() <= (<$count>::MAX >> u32::from($signed)) as usize,
                    "save: a list is too long for its count",
                )?;
                self.0.iter().try_for_each(|item| item.validate(version))
            }
        }
    )*};
}

list! {
    /// Items behind a `u8` count.
    List8(u8, false);
    /// Items behind a `u16` count.
    List16(u16, true);
    /// Items behind a `u32` count.
    List32(u32, true);
}

/// Declare a record whose fields are read and written in order.
///
/// ```ignore
/// wire_struct! {
///     /// Doc.
///     pub struct Thing(version) {
///         first: u32,
///         later: u16 => version >= 0x70,
///     }
/// }
/// ```
///
/// A field with `=> condition` exists only when the condition holds for the save's file version,
/// and is left at its default otherwise. The parenthesised name is the file version, for those
/// conditions to use.
macro_rules! wire_struct {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident($version:ident) {
            $( $(#[$fmeta:meta])* $field:ident : $ty:ty $(=> $when:expr)? ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Default, Eq, PartialEq)]
        #[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
        $vis struct $name {
            $( $(#[$fmeta])* pub $field: $ty, )*
        }

        impl $crate::rpg::save::wire::Wire for $name {
            #[allow(clippy::overly_complex_bool_expr, unused_variables)]
            fn read(
                cursor: &mut $crate::rpg::coder::Cursor<'_>,
                $version: u16,
            ) -> Result<Self, $crate::error::WolfError> {
                Ok(Self {
                    $( $field: if true $(&& $when)? {
                        <$ty as $crate::rpg::save::wire::Wire>::read(cursor, $version)?
                    } else {
                        <$ty as Default>::default()
                    }, )*
                })
            }

            #[allow(clippy::overly_complex_bool_expr, unused_variables)]
            fn write(&self, sink: &mut $crate::rpg::coder::Sink, $version: u16) {
                $( if true $(&& $when)? {
                    $crate::rpg::save::wire::Wire::write(&self.$field, sink, $version);
                } )*
            }

            #[allow(clippy::overly_complex_bool_expr, unused_variables)]
            fn validate(&self, $version: u16) -> Result<(), $crate::error::WolfError> {
                $( if true $(&& $when)? {
                    $crate::rpg::save::wire::Wire::validate(&self.$field, $version)?;
                } )*
                Ok(())
            }
        }
    };
}

pub(crate) use wire_struct;
