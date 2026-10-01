//! Putting a data file back together: the inverse of [`Decoded::load`].
//!
//! Every layer Wolf wraps a data file in is an XOR or CTR stream, so encrypting is the same
//! arithmetic as decrypting; only the order flips. Given the [`Encoding`] a decode recorded, this
//! module replays those layers backwards and hands back the bytes that were on disk.
//!
//! ```no_run
//! # use fenriir::rpg::{coder::{Decoded, FileType}, encoder::DataFile, map::Map};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let bytes = std::fs::read("Map001.mps")?;
//! let decoded = Decoded::load(&bytes, FileType::Map, None)?;
//!
//! let mut map = Map::parse(&mut decoded.cursor())?;
//! // ... edit `map` ...
//!
//! let mut file = DataFile::from_decoded(&decoded);
//! file.set_payload(map.dump());
//! std::fs::write("Map001.mps", file.finish()?)?;
//! # Ok(())
//! # }
//! ```
//!
//! With the payload left alone, `finish` reproduces the input byte for byte.
//!
//! Nothing here requires a file to have come from a Wolf game at all: [`DataFile::new`] takes any
//! bytes and any [`Encoding`], so an arbitrary buffer can be wrapped in Wolf's crypto.

use alloc::{boxed::Box, vec::Vec};

use crate::{
    crypt::{customrng::RngData, datadecrypt},
    error::WolfError,
    rng::MsvcRand,
    rpg::{
        coder::{Decoded, Encoding, Step, project_seed},
        lz4,
    },
};

/// A data file waiting to be written back out.
///
/// `prefix` is whatever sat in front of the payload after decoding - a leading zero byte, a Wolf
/// 3.1 key block, a Wolf 3.3 header - and is spliced back in front of `payload` before any layer
/// is re-applied. That matters because the LZ4 header offsets a decode recorded are absolute.
#[derive(Clone, Debug)]
pub struct DataFile {
    prefix: Vec<u8>,
    payload: Vec<u8>,
    encoding: Encoding,
}

impl DataFile {
    /// Take a decoded file apart into the pieces needed to rebuild it.
    ///
    /// `finish` on the result reproduces the bytes [`Decoded::load`] was given.
    #[must_use]
    pub fn from_decoded(decoded: &Decoded<'_>) -> Self {
        Self {
            prefix: decoded.prefix().to_vec(),
            payload: decoded.bytes().to_vec(),
            encoding: decoded.encoding().clone(),
        }
    }

    /// Wrap arbitrary bytes in an arbitrary encoding.
    #[must_use]
    pub const fn new(payload: Vec<u8>, encoding: Encoding) -> Self {
        Self {
            prefix: Vec::new(),
            payload,
            encoding,
        }
    }

    /// Set the bytes that sit in front of the payload.
    #[must_use]
    pub fn with_prefix(mut self, prefix: Vec<u8>) -> Self {
        self.prefix = prefix;
        self
    }

    /// Replace the payload, keeping the prefix and the encoding.
    pub fn set_payload(&mut self, payload: Vec<u8>) {
        self.payload = payload;
    }

    /// The payload, to edit in place.
    pub const fn payload_mut(&mut self) -> &mut Vec<u8> {
        &mut self.payload
    }

    /// The payload as it stands.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// The encoding that will be re-applied.
    #[must_use]
    pub const fn encoding(&self) -> &Encoding {
        &self.encoding
    }

    /// Re-apply every layer and return the bytes to write to disk.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] when the payload is too short for a layer the encoding names, and
    /// [`WolfError::Decrypt`] when a cipher rejects it.
    pub fn finish(self) -> Result<Vec<u8>, WolfError> {
        let mut data = self.prefix;
        data.extend_from_slice(&self.payload);

        // The decode peeled layers off outermost-first, so putting them back runs the list
        // backwards.
        for step in self.encoding.steps().iter().rev() {
            data = apply(data, step)?;
        }

        Ok(data)
    }
}

/// Re-apply one layer.
fn apply(mut data: Vec<u8>, step: &Step) -> Result<Vec<u8>, WolfError> {
    match step {
        Step::ProjectXor { key } => {
            MsvcRand::new(project_seed(*key)).xor(&mut data);
            Ok(data)
        }

        Step::V2_0 { header, seed_indices } => {
            let seeds = [
                header[seed_indices[0]],
                header[seed_indices[1]],
                header[seed_indices[2]],
            ];
            datadecrypt::v2_0::encrypt(&mut data, seeds);

            let mut out = Vec::with_capacity(header.len() + data.len());
            out.extend_from_slice(header);
            out.extend_from_slice(&data);
            Ok(out)
        }

        Step::V3_3 { seed_indices } => {
            let mut rd = Box::new(RngData::new());
            datadecrypt::v3_3::encrypt(&mut data, &mut rd, *seed_indices).ok_or(WolfError::Decrypt {
                what: "Wolf 3.3 encryption failed",
            })?;
            Ok(data)
        }

        Step::V3_5 { header, kind } => {
            // The decode replaced the Pro header with a ten-byte magic; swap it back.
            let magic_len = kind.magic().len();
            let body = data
                .get(magic_len..)
                .ok_or(WolfError::Truncated { what: "Wolf 3.5 magic" })?;

            let mut out = Vec::with_capacity(header.len() + body.len());
            out.extend_from_slice(header);
            out.extend_from_slice(body);

            datadecrypt::v3_5::encrypt(&mut out, *kind).ok_or(WolfError::Decrypt {
                what: "Wolf 3.5 encryption failed",
            })?;
            Ok(out)
        }

        Step::Lz4 { header_len } => {
            let body = data
                .get(*header_len..)
                .ok_or(WolfError::Truncated { what: "LZ4 header" })?;
            let pressed = lz4::compress(body);

            let mut out = Vec::with_capacity(*header_len + 8 + pressed.len());
            out.extend_from_slice(&data[..*header_len]);
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(pressed.len() as u32).to_le_bytes());
            out.extend_from_slice(&pressed);
            Ok(out)
        }
    }
}
