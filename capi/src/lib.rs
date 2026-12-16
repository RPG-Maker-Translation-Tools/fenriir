#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod runtime;
pub use runtime::*;

mod archive;
mod buffer;
mod builder;
mod data;
mod error;
#[cfg(feature = "std")]
mod game;
mod primitives;
mod pro;
mod wolfx;

pub use archive::*;
pub use buffer::{FenriirBuffer, fenriir_buffer_free};
pub use builder::*;
pub use data::*;
pub use error::*;
#[cfg(feature = "std")]
pub use game::*;
pub use primitives::*;
pub use pro::*;
pub use wolfx::*;

/// The version of this library, as UTF-8 (not NUL-terminated) with its length in `out_len`. The
/// pointer lives forever.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_version(out_len: *mut usize) -> *const u8 {
    buffer::lend(env!("CARGO_PKG_VERSION").as_bytes(), out_len)
}
