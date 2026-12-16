//! Read and edit maps, common events, databases, game settings and saves.
//!
//! For project files, call [`coder::Decoded::load`] and pass its cursor to the
//! matching parser. After editing, validate the model and give its dumped bytes
//! to [`encoder::DataFile`]. For a `.sav` file, go directly to [`save::Save::parse`].
//!
//! ```no_run
//! use fenriir::rpg::{coder::{Decoded, FileType}, map::Map};
//!
//! let bytes = std::fs::read("Map001.mps")?;
//! let decoded = Decoded::load(&bytes, FileType::Map, None)?;
//! let map = Map::parse(&mut decoded.cursor())?;
//! println!("{} x {} tiles", map.width, map.height);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod bytes;
pub mod coder;
pub mod command;
pub mod common_events;
pub mod database;
pub mod encoder;
pub mod game_dat;
pub mod lz4;
pub mod map;
pub mod save;
#[cfg(feature = "serde")]
pub mod serde_impl;
