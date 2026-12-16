#![cfg_attr(not(test), no_std)]
#![doc = include_str!("../README.md")]
#![allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap, clippy::cast_sign_loss)]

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
