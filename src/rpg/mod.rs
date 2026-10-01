//! Wolf's project data files - maps, databases, common events and `Game.dat` - and its save files.
//!
//! The project files sit *inside* an archive, and are separately encrypted - see [`coder`] for
//! undoing that. A save is a loose file with a cipher of its own, and has its own codec: see [`save`].
//!
//! Every type here both parses and writes: a `parse` reads one out of a [`coder::Cursor`], and a
//! `dump` writes it back through a [`coder::Sink`]. Both ends of that trade are the file's own
//! binary wire format - `dump` produces raw bytes fit to write straight into an archive, never
//! text of any kind. Writing produces the *decoded* form, and a value that came straight out of a
//! parse writes back byte for byte, which is what `examples/fixture_check.rs` checks against a
//! real game.
//!
//! To get from there back to what was on disk - the encryption and the LZ4 layer re-applied - hand
//! the [`coder::Decoded`] and the new payload to [`encoder::DataFile`], which replays every layer
//! the decode peeled off.
//!
//! Serialization to a text format (JSON, YAML, ...) is a wholly separate concern, behind the
//! `serde` feature - see `serde_impl`.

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
