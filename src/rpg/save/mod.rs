//! `Save/*.sav` - the player's progress.
//!
//! Two save generations are understood, told apart by what their bytes decrypt to:
//!
//! - [`Generation::Seeded`], Wolf 2.x: a 20-byte crypt header, then everything else XORed with
//!   three `rand() >> 12` passes seeded from the header's own bytes 0, 3 and 9 - exactly an old
//!   map's cipher ([`datadecrypt::v2_0`]). The games of contests 1, 2, 4, 5, 11 and 16, the ones
//!   with a save to check, all write this. Header byte 2 is a checksum of the decrypted payload.
//! - [`Generation::Compressed`], the Wolf 3.3x editor's: the 3.3 data-file keystream (a 128-byte
//!   MT19937 table, [`v3_3::rng_decrypt`]) seeded from header bytes 0, 1 and 5, over a 28-byte
//!   header whose last eight bytes are the payload's decoded and encoded sizes, then the payload
//!   as one LZ4 block. Both generations carry the same records.
//!
//! In both, header byte 6 is `0x55` when the text is UTF-8. [`RawSave`] is the cipher layer alone:
//! the header and the decompressed payload as bytes. [`Save`] reads the payload into its records,
//! which is what to edit: the layout follows the format Sinflower worked out for
//! [WolfSave](https://github.com/Sinflower/WolfSave) (MIT), version gate for version gate, up to file
//! version `0x8E`, plus the one field file version `0x92` adds. Both write back what they read,
//! byte for byte for [`Generation::Seeded`]; [`Generation::Compressed`] reads back to an equal save,
//! but its LZ4 block is rewritten and can differ from the game's (see [`lz4`]).
//!
//! The Wolf 3.5 editor's own saves carry one more small layer that is not understood yet;
//! [`RawSave::parse`] reports them as [`WolfError::BadMagic`] or [`WolfError::Decrypt`].

pub mod parts;
pub mod variables;
pub mod wire;

use crate::{
    crypt::datadecrypt::{self, DEFAULT_SEEDS, SeedIndices, v3_3},
    error::WolfError,
    rng::gen_mt_seed,
    rpg::{
        coder::{Cursor, Sink, try_zeroed},
        lz4,
    },
};
use alloc::vec::Vec;
use parts::{Part1, Part2, Part3, Part4, Part5, Part7};
use variables::VariableDatabase;
use wire::{Text16, Wire};

/// Bytes of the crypt header every save starts with, in either generation.
///
/// A [`Generation::Compressed`] save has eight more bytes after it - the two sizes - which are
/// worked out from the payload rather than kept.
pub const CRYPT_HEADER_SIZE: usize = 20;

/// Bytes of header a [`Generation::Compressed`] save has before its LZ4 block.
const COMPRESSED_HEADER_SIZE: usize = 28;

/// Which header bytes seed a [`Generation::Compressed`] save's keystream.
const COMPRESSED_SEEDS: SeedIndices = [0, 1, 5];

/// The first byte of every decrypted payload, and the last.
///
/// It is the same across all the saves seen, which is what tells a decrypted save from a file that
/// merely went through the wrong cipher - nothing else in the format says which generation it is.
pub const LEAD_BYTE: u8 = 0x19;

/// The newest file version [`Save`] knows the whole layout of, short of the exceptions in
/// [`Save::from_raw`]: WolfSave's last, `0x8E`.
pub const HIGHEST_VERSION: u16 = 0x8E;

/// The one file version past [`HIGHEST_VERSION`] that has been seen in a real save (the Wolf 3.3x
/// editor's).
///
/// Its layout is `0x8E`'s plus four bytes at the end of [`Part2`]; versions `0x8F` to
/// `0x91` are unknown, since it is not known which of the four bytes each added.
pub const NEWER_VERSION: u16 = 0x92;

/// Where a [`Generation::Seeded`] header keeps the checksum of the decrypted payload.
const CHECKSUM_AT: usize = 2;

/// Where the header says the text is UTF-8: `0x55` there, the way every other Wolf file does.
const UTF8_FLAG_AT: usize = 6;

/// Which cipher a save is in.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum Generation {
    /// Wolf 2.x: three seeded `rand()` XOR passes over everything after a 20-byte header.
    Seeded,
    /// The Wolf 3.3x editor's: an MT19937 keystream over a 28-byte header and an LZ4 block.
    Compressed,
}

/// A decrypted save, not yet read into records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawSave {
    /// The first 20 bytes of the header, decrypted. In a [`Generation::Seeded`] save the seeds are
    /// its bytes 0, 3 and 9, and byte 2 is rewritten by [`RawSave::dump`] to match the payload; in
    /// a [`Generation::Compressed`] one they are bytes 0, 1 and 5, and nothing is rewritten. Changing
    /// a seed byte re-keys the file.
    pub header: [u8; CRYPT_HEADER_SIZE],
    /// Everything after the header, decrypted and, for [`Generation::Compressed`], decompressed.
    pub payload: Vec<u8>,
    /// Which cipher the file is in, and which [`RawSave::dump`] writes it in.
    pub generation: Generation,
}

impl RawSave {
    /// Decrypt a save as it sits on disk, in whichever generation it is.
    ///
    /// The newer cipher is tried first: its header has to state the file's exact length, where all
    /// that vouches for the older one is a single byte, which a newer save matches once in 256.
    /// The header's checksum, where there is one, is not checked: it is recomputed by
    /// [`RawSave::dump`] either way.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] when `bytes` is shorter than the crypt header,
    /// [`WolfError::BadMagic`] when neither cipher leaves a payload that starts with
    /// [`LEAD_BYTE`], and [`WolfError::Decrypt`] or [`WolfError::Malformed`] when the sizes in a
    /// header fit a [`Generation::Compressed`] save but its LZ4 block does not decode.
    pub fn parse(bytes: &[u8]) -> Result<Self, WolfError> {
        match Self::parse_compressed(bytes) {
            Err(WolfError::BadMagic) => Self::parse_seeded(bytes),
            other => other,
        }
    }

    fn parse_seeded(bytes: &[u8]) -> Result<Self, WolfError> {
        let (header, body) = bytes
            .split_first_chunk::<CRYPT_HEADER_SIZE>()
            .ok_or(WolfError::Truncated { what: "crypt header" })?;

        let mut payload = body.to_vec();
        datadecrypt::v2_0::decrypt(&mut payload, seeds(header));

        if payload.first() != Some(&LEAD_BYTE) {
            return Err(WolfError::BadMagic);
        }

        Ok(Self {
            header: *header,
            payload,
            generation: Generation::Seeded,
        })
    }

    fn parse_compressed(bytes: &[u8]) -> Result<Self, WolfError> {
        if bytes.len() <= COMPRESSED_HEADER_SIZE {
            return Err(WolfError::BadMagic);
        }

        let mut data = bytes.to_vec();
        let seed = gen_mt_seed(COMPRESSED_SEEDS.map(|index| data[index]));
        v3_3::rng_decrypt(&mut data, seed);

        // Only a file whose header sizes add up to the file is taken for this generation at all;
        // anything else is not a save, and says so the way the other cipher does.
        let decoded_len = u32::from_le_bytes([data[20], data[21], data[22], data[23]]) as usize;
        let encoded_len = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
        if encoded_len != data.len() - COMPRESSED_HEADER_SIZE {
            return Err(WolfError::BadMagic);
        }

        // An LZ4 block cannot expand a byte into more than 255, so a size beyond that is a lie
        // that must not become an allocation.
        if decoded_len > encoded_len.saturating_mul(255) {
            return Err(WolfError::Malformed {
                what: "decoded size of a save",
                offset: 20,
            });
        }

        let mut payload = try_zeroed(decoded_len).ok_or(WolfError::Malformed {
            what: "decoded size of a save cannot be allocated",
            offset: 20,
        })?;
        if lz4_flex::block::decompress_into(&data[COMPRESSED_HEADER_SIZE..], &mut payload).ok() != Some(decoded_len) {
            return Err(WolfError::Decrypt {
                what: "LZ4 block of a save",
            });
        }

        if payload.first() != Some(&LEAD_BYTE) {
            return Err(WolfError::BadMagic);
        }

        let mut header = [0; CRYPT_HEADER_SIZE];
        header.copy_from_slice(&data[..CRYPT_HEADER_SIZE]);
        Ok(Self {
            header,
            payload,
            generation: Generation::Compressed,
        })
    }

    /// Encrypt back to the bytes a game reads, in [`RawSave::generation`]'s cipher.
    ///
    /// The three XOR passes of a [`Generation::Seeded`] save commute and each is its own inverse, so
    /// this is [`RawSave::parse`] run backwards, with the checksum in the header made to match the
    /// payload: an unedited save comes back byte for byte. A [`Generation::Compressed`] save has its
    /// sizes recomputed and its payload compressed again, which gives an equal save back but not
    /// always the same LZ4 bytes - whether it matches the game's has not been checked since the compressor learned Wolf's 32-bit hashing for 64 KB and more.
    #[must_use]
    pub fn dump(&self) -> Vec<u8> {
        match self.generation {
            Generation::Seeded => {
                let mut header = self.header;
                header[CHECKSUM_AT] = self.payload.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));

                let mut out = Vec::with_capacity(CRYPT_HEADER_SIZE + self.payload.len());
                out.extend_from_slice(&header);
                out.extend_from_slice(&self.payload);
                datadecrypt::v2_0::encrypt(&mut out[CRYPT_HEADER_SIZE..], seeds(&header));
                out
            }
            Generation::Compressed => {
                let block = lz4::compress(&self.payload);

                let mut out = Vec::with_capacity(COMPRESSED_HEADER_SIZE + block.len());
                out.extend_from_slice(&self.header);
                out.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
                out.extend_from_slice(&(block.len() as u32).to_le_bytes());
                out.extend_from_slice(&block);
                v3_3::rng_decrypt(&mut out, gen_mt_seed(COMPRESSED_SEEDS.map(|index| self.header[index])));
                out
            }
        }
    }

    /// Whether the save's text is UTF-8 rather than Shift-JIS.
    #[must_use]
    pub const fn is_utf8(&self) -> bool {
        self.header[UTF8_FLAG_AT] == 0x55
    }
}

/// The three seeds a [`Generation::Seeded`] crypt header holds.
fn seeds(header: &[u8; CRYPT_HEADER_SIZE]) -> [u8; 3] {
    DEFAULT_SEEDS.map(|index| header[index])
}

/// A save, read into records.
///
/// Most of what is in them is not understood, so most fields are numbered, not named - see
/// [`parts`]. What is worth reaching for is [`Save::variables`]: the game's own database as it
/// stands, where gold, levels and items live.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Save {
    /// The crypt header, as [`RawSave::header`].
    pub header: [u8; CRYPT_HEADER_SIZE],
    /// Which cipher the file is in, and which [`Save::dump`] writes it in.
    pub generation: Generation,
    /// The game's title.
    pub name: Text16,
    /// The file version, which decides the layout of most records. Never above
    /// [`HIGHEST_VERSION`] but for [`NEWER_VERSION`] in a save that parsed; changing it changes how
    /// everything after it is written.
    pub version: u16,
    /// The first record.
    pub part1: Part1,
    /// The second.
    pub part2: Part2,
    /// The third.
    pub part3: Part3,
    /// The fourth.
    pub part4: Part4,
    /// The fifth.
    pub part5: Part5,
    /// The game's variable database.
    pub variables: VariableDatabase,
    /// The last record.
    pub part7: Part7,
}

impl Save {
    /// Decrypt and read a save as it sits on disk.
    ///
    /// # Errors
    ///
    /// Whatever [`RawSave::parse`] says, and [`WolfError::Malformed`] for a file version whose
    /// layout is not known (above [`HIGHEST_VERSION`] but [`NEWER_VERSION`]),
    /// [`WolfError::Truncated`] or [`WolfError::Malformed`] where a record does not read, and
    /// [`WolfError::TrailingBytes`] if the records end before the file does.
    pub fn parse(bytes: &[u8]) -> Result<Self, WolfError> {
        Self::from_raw(&RawSave::parse(bytes)?)
    }

    /// Read the records out of an already decrypted save.
    ///
    /// # Errors
    ///
    /// As [`Save::parse`], past the decryption.
    pub fn from_raw(raw: &RawSave) -> Result<Self, WolfError> {
        let mut cursor = Cursor::new(&raw.payload, raw.is_utf8());
        cursor.expect_u8(LEAD_BYTE, "save lead byte")?;

        let name = Text16::read(&mut cursor, 0)?;
        let version = u16::read(&mut cursor, 0)?;
        if version > HIGHEST_VERSION && version != NEWER_VERSION {
            return Err(WolfError::Malformed {
                what: "save file version whose layout is not known",
                offset: cursor.offset() as u32,
            });
        }

        let save = Self {
            header: raw.header,
            generation: raw.generation,
            name,
            version,
            part1: Part1::read(&mut cursor, version)?,
            part2: Part2::read(&mut cursor, version)?,
            part3: Part3::read(&mut cursor, version)?,
            part4: Part4::read(&mut cursor, version)?,
            part5: Part5::read(&mut cursor, version)?,
            variables: VariableDatabase::read(&mut cursor, version)?,
            part7: Part7::read(&mut cursor, version)?,
        };

        // One byte is left: the lead byte again, as an end marker.
        if cursor.remaining() > 1 {
            return Err(WolfError::TrailingBytes {
                remaining: (cursor.remaining() - 1) as u32,
            });
        }
        cursor.expect_u8(LEAD_BYTE, "save end byte")?;
        Ok(save)
    }

    /// Check that [`Save::dump`] can write this save so that it reads back, with nothing cut off.
    /// Worth calling on anything edited: `dump` writes whatever it is given.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first thing that does not fit the format.
    pub fn validate(&self) -> Result<(), WolfError> {
        let version = self.version;
        WolfError::require(
            version <= HIGHEST_VERSION || version == NEWER_VERSION,
            "save: a file version whose layout is not known",
        )?;
        self.name.validate(version)?;
        self.part1.validate(version)?;
        self.part2.validate(version)?;
        self.part3.validate(version)?;
        self.part4.validate(version)?;
        self.part5.validate(version)?;
        self.variables.validate(version)?;
        self.part7.validate(version)
    }

    /// Write the records back out as a decrypted save.
    #[must_use]
    pub fn to_raw(&self) -> RawSave {
        let mut sink = Sink::with_capacity(0x10000, self.is_utf8());
        sink.u8(LEAD_BYTE);
        self.name.write(&mut sink, 0);
        self.version.write(&mut sink, 0);
        self.part1.write(&mut sink, self.version);
        self.part2.write(&mut sink, self.version);
        self.part3.write(&mut sink, self.version);
        self.part4.write(&mut sink, self.version);
        self.part5.write(&mut sink, self.version);
        self.variables.write(&mut sink, self.version);
        self.part7.write(&mut sink, self.version);
        sink.u8(LEAD_BYTE);

        RawSave {
            header: self.header,
            payload: sink.into_vec(),
            generation: self.generation,
        }
    }

    /// Encrypt back to the bytes a game reads, as [`RawSave::dump`] does.
    #[must_use]
    pub fn dump(&self) -> Vec<u8> {
        self.to_raw().dump()
    }

    /// Whether the save's text is UTF-8 rather than Shift-JIS.
    #[must_use]
    pub const fn is_utf8(&self) -> bool {
        self.header[UTF8_FLAG_AT] == 0x55
    }
}
