#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
// The one safety contract every function shares is stated once, in the README and the C header.
#![allow(clippy::missing_safety_doc)]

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
mod pro;
mod wolfx;

pub use archive::*;
pub use buffer::{FenriirBuffer, fenriir_buffer_free};
pub use builder::*;
pub use data::*;
pub use error::*;
#[cfg(feature = "std")]
pub use game::*;
pub use pro::*;
pub use wolfx::*;

/// The version of this library, as UTF-8 (not NUL-terminated) with its length in `out_len`. The
/// pointer lives forever.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_version(out_len: *mut usize) -> *const u8 {
    buffer::lend(env!("CARGO_PKG_VERSION").as_bytes(), out_len)
}
