#![cfg_attr(not(test), no_std)]
#![doc = include_str!("../README.md")]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::single_match_else,
    // Hex constant tables (S-boxes, round constants, magic bytes) read worse with separators.
    clippy::unreadable_literal,
    // The RNGs have a `next` that is deliberately not `Iterator::next`: they are infinite,
    // stateful, and always driven by an explicit call count.
    clippy::should_implement_trait,
    // `x & 0xFFFFF == 0` mirrors the source these algorithms were ported from; rewriting it as
    // `trailing_zeros` would obscure the comparison against that source.
    clippy::verbose_bit_mask,
    // `RngData` is 32 KiB by design - that is the size the format specifies.
    clippy::large_stack_arrays,
    // A few functions are long because the algorithm they mirror is one long C++ function, and
    // splitting them would make the correspondence harder to audit.
    clippy::too_many_lines,
    clippy::option_if_let_else,
)]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod crypt;
pub mod dxa;
#[cfg(feature = "std")]
pub mod game;

pub mod error;
pub mod pro;

pub mod rng;
pub mod rpg;
pub mod wolfx;
