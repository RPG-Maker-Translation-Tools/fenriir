//! Read the title, fonts and startup settings in `BasicData/Game.dat`.
//!
//! Pass the original encryption flag to [`GameDat::parse`], [`GameDat::fix_up`] and
//! [`GameDat::dump`]. Call `fix_up` after editing to update sizes and offsets.
//!
//! ```no_run
//! use fenriir::rpg::{bytes::Bytes, coder::{Decoded, FileType}, game_dat::GameDat, encoder::DataFile};
//!
//! let bytes = std::fs::read("Game.dat")?;
//! let file = Decoded::load(&bytes, FileType::GameDat, None)?;
//! let encrypted = file.was_encrypted();
//! let mut game = GameDat::parse(&mut file.cursor(), encrypted)?;
//! game.title = Bytes::borrowed(b"New title");
//! game.validate()?;
//! game.fix_up(encrypted);
//! let mut output = DataFile::from_decoded(&file);
//! output.set_payload(game.dump(encrypted));
//! std::fs::write("Edited.dat", output.finish()?)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    error::WolfError,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Magic, Sink},
    },
};
use alloc::vec::Vec;

/// The file's magic. Byte 8 becomes `0x55` when its text is UTF-8.
pub const MAGIC: Magic = Magic {
    bytes: &[0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x4D, 0x00],
    utf8_index: 8,
};

/// What `Game.dat` usually carries in slot 1.
///
/// Not actually fixed: some real games (at least one recent WOLF RPG Editor build) leave it empty, so [`GameDat::parse`] no longer asserts it and
/// [`GameDat::magic_string`] just round-trips whatever was there.
pub const MAGIC_STRING: &[u8] = b"0000-0000";

/// A parsed `Game.dat`.
///
/// The string slots past the seventh arrived over successive Wolf versions, so how many are
/// present depends on [`GameDat::string_count`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct GameDat<'a> {
    /// Whether the file's text is UTF-8 rather than Shift-JIS, as its magic declared.
    pub is_utf8: bool,
    /// Unknown leading byte run.
    pub unknown1: Bytes<'a>,
    /// How many string slots the file declares.
    pub string_count: u32,
    /// Slot 0: the game's title.
    pub title: Bytes<'a>,
    /// Slot 1: usually [`MAGIC_STRING`], but not always - see its docs.
    pub magic_string: Bytes<'a>,
    /// Slot 2. Despite sitting among the strings, this is a byte array, not text.
    pub decrypt_key: Bytes<'a>,
    /// Slot 3: the main font.
    pub font: Bytes<'a>,
    /// Slots 4-6: three alternate fonts.
    pub sub_fonts: [Bytes<'a>; 3],
    /// Slot 7: the default player graphic.
    pub default_pc_graphic: Bytes<'a>,
    /// Slot 8, present from `string_count >= 9`.
    pub title_plus: Option<Bytes<'a>>,
    /// Slot 9, present from `string_count > 9`.
    pub road_img: Option<Bytes<'a>>,
    /// Slot 10, likewise.
    pub gauge_img: Option<Bytes<'a>>,
    /// Slot 11, likewise.
    pub start_up_msg: Option<Bytes<'a>>,
    /// Slot 12, likewise.
    pub title_msg: Option<Bytes<'a>>,
    /// Slot 13, present from `string_count > 13`.
    pub unknown_string14: Option<Bytes<'a>>,
    /// The file size the header records, which a writer has to recompute.
    pub file_size: u32,
    /// Unknown size field.
    pub unknown_size: u32,
    /// Unknown block, stored as a count of 16-bit words.
    pub unknown_word_data: Bytes<'a>,
    /// An offset a writer has to shift when the file's length changes.
    pub int_offset1: u32,
    /// Likewise.
    pub int_offset2: u32,
    /// Everything after the offsets, preserved.
    pub unknown2: Bytes<'a>,
    /// How long [`GameDat::dump`] was when the file was parsed, which [`GameDat::fix_up`] measures
    /// growth against. It is not part of the format and `dump` never writes it.
    ///
    /// It has to be a field because [`GameDat::file_size`] cannot stand in for it: that is the
    /// *on-disk* length minus one, and a protected file's header makes that longer than the dump.
    pub parsed_len: u32,
}

impl<'a> GameDat<'a> {
    /// Parse a decoded `Game.dat`.
    ///
    /// `was_encrypted` says whether decryption consumed the file's magic - see
    /// [`Decoded::was_encrypted`](crate::rpg::coder::Decoded::was_encrypted).
    ///
    /// # Errors
    ///
    /// [`WolfError::BadMagic`] and [`WolfError::Truncated`].
    pub fn parse(cursor: &mut Cursor<'a>, was_encrypted: bool) -> Result<Self, WolfError> {
        if !was_encrypted {
            cursor.verify_magic(&MAGIC)?;
        }
        let is_utf8 = cursor.is_utf8();

        let unknown1 = Bytes::from(cursor.read_byte_array()?);
        let string_count = cursor.u32()?;

        let title = cursor.read_str()?.into();
        let magic_string = cursor.read_str()?.into();

        // Slot 2 is length-prefixed like a string but is really the archive decrypt key.
        let decrypt_key = Bytes::from(cursor.read_byte_array()?);
        let font = cursor.read_str()?.into();

        let sub_fonts = [
            cursor.read_str()?.into(),
            cursor.read_str()?.into(),
            cursor.read_str()?.into(),
        ];
        let default_pc_graphic = cursor.read_str()?.into();

        let title_plus = (string_count >= 9)
            .then(|| cursor.read_str().map(Bytes::from))
            .transpose()?;

        let (road_img, gauge_img, start_up_msg, title_msg) = if string_count > 9 {
            (
                Some(cursor.read_str()?.into()),
                Some(cursor.read_str()?.into()),
                Some(cursor.read_str()?.into()),
                Some(cursor.read_str()?.into()),
            )
        } else {
            (None, None, None, None)
        };

        let unknown_string14 = (string_count > 13)
            .then(|| cursor.read_str().map(Bytes::from))
            .transpose()?;

        let file_size = cursor.u32()?;
        let unknown_size = cursor.u32()?;

        let word_count = cursor.u32()? as usize;
        let unknown_word_data = Bytes::from(cursor.bytes(word_count.saturating_mul(2))?);

        let int_offset1 = cursor.u32()?;
        let int_offset2 = cursor.u32()?;

        let unknown2 = Bytes::from(cursor.bytes(cursor.remaining())?);
        let parsed_len = cursor.offset() as u32;

        Ok(Self {
            is_utf8,
            unknown1,
            string_count,
            title,
            magic_string,
            decrypt_key,
            font,
            sub_fonts,
            default_pc_graphic,
            title_plus,
            road_img,
            gauge_img,
            start_up_msg,
            title_msg,
            unknown_string14,
            file_size,
            unknown_size,
            unknown_word_data,
            int_offset1,
            int_offset2,
            unknown2,
            parsed_len,
        })
    }

    /// Check that [`GameDat::dump`] can write this file so that it reads back as it is. Worth
    /// calling on anything edited: `dump` itself writes whatever it is given.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first field that does not fit the format.
    pub fn validate(&self) -> Result<(), WolfError> {
        WolfError::require(
            self.title_plus.is_some() == (self.string_count >= 9),
            "Game.dat: `title_plus` goes with a `string_count` of 9 or more",
        )?;
        let later = [&self.road_img, &self.gauge_img, &self.start_up_msg, &self.title_msg];
        WolfError::require(
            later.iter().all(|text| text.is_some() == (self.string_count > 9)),
            "Game.dat: slots 9 to 12 go with a `string_count` above 9",
        )?;
        WolfError::require(
            self.unknown_string14.is_some() == (self.string_count > 13),
            "Game.dat: `unknown_string14` goes with a `string_count` above 13",
        )?;
        WolfError::require(
            self.unknown_word_data.len().is_multiple_of(2),
            "Game.dat: `unknown_word_data` has an odd length",
        )
    }

    /// Write the file back out, as the decoded binary bytes - the same wire format
    /// [`Decoded::load`](crate::rpg::coder::Decoded::load) undid, not text of any kind.
    ///
    /// `was_encrypted` must match what [`GameDat::parse`] was given.
    ///
    /// [`GameDat::file_size`] and the two integer offsets go back exactly as they were read, so
    /// an unmodified file round-trips byte for byte. Editing any of the strings moves what those
    /// offsets point at - call [`GameDat::fix_up`] afterwards to bring them back into line.
    #[must_use]
    pub fn dump(&self, was_encrypted: bool) -> Vec<u8> {
        let mut sink = Sink::with_capacity(1024, self.is_utf8);

        if !was_encrypted {
            sink.write_magic(&MAGIC);
        }

        sink.write_byte_array(&self.unknown1);
        sink.u32(self.string_count);

        sink.write_str(&self.title);
        sink.write_str(&self.magic_string);

        // Slot 2 is length-prefixed like a string but is really the archive decrypt key.
        sink.write_byte_array(&self.decrypt_key);
        sink.write_str(&self.font);

        for font in &self.sub_fonts {
            sink.write_str(font);
        }
        sink.write_str(&self.default_pc_graphic);

        for text in [
            self.title_plus.as_ref(),
            self.road_img.as_ref(),
            self.gauge_img.as_ref(),
            self.start_up_msg.as_ref(),
            self.title_msg.as_ref(),
            self.unknown_string14.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            sink.write_str(text);
        }

        sink.u32(self.file_size);
        sink.u32(self.unknown_size);

        sink.u32(self.unknown_word_data.len() as u32 / 2);
        sink.bytes(&self.unknown_word_data);

        sink.u32(self.int_offset1);
        sink.u32(self.int_offset2);
        sink.bytes(&self.unknown2);

        sink.into_vec()
    }

    /// Shift [`GameDat::file_size`] and the two integer offsets by however much the file grew or
    /// shrank since it was parsed.
    ///
    /// Only needed after editing: a file straight out of [`GameDat::parse`] already holds the
    /// right values, and this leaves them alone. Calling it twice is harmless.
    pub fn fix_up(&mut self, was_encrypted: bool) {
        let size = self.dump(was_encrypted).len() as u32;
        let shift = size.wrapping_sub(self.parsed_len);

        self.file_size = self.file_size.wrapping_add(shift);
        self.int_offset1 = self.int_offset1.wrapping_add(shift);
        self.int_offset2 = self.int_offset2.wrapping_add(shift);
        self.parsed_len = size;
    }
}
