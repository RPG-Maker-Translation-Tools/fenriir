//! Read shared scripts from `BasicData/CommonEvent.dat` with [`CommonEvents::parse`].
//! Each [`CommonEvent`] has a single list of commands. Use its ID to identify the script.
//!
//! ```no_run
//! use fenriir::rpg::{coder::{Decoded, FileType}, common_events::CommonEvents};
//!
//! let bytes = std::fs::read("CommonEvent.dat")?;
//! let file = Decoded::load(&bytes, FileType::CommonEvent, None)?;
//! let scripts = CommonEvents::parse(&mut file.cursor())?;
//! for event in &scripts.events {
//!     println!("Event {}: {} commands", event.id, event.commands.len());
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    error::WolfError,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Magic, Sink},
        command::Command,
    },
};
use alloc::{boxed::Box, vec::Vec};

/// The file's magic. Byte 5 becomes `0x55` when its text is UTF-8.
pub const MAGIC: Magic = Magic {
    bytes: &[0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x43, 0x00],
    utf8_index: 5,
};

/// The two versions whose payload is LZ4-packed and whose commands carry Wolf 3.5's blob.
pub const VERSIONS_V35: [u8; 2] = [0x93, 0xCC];

/// How many strings the fixed block near the end of each event holds.
const UNKNOWN8_COUNT: usize = 100;
/// Bytes of the fixed block before it.
const UNKNOWN7_SIZE: usize = 0x1D;

const HEADER_INDICATOR: u8 = 0x8E;
const DATA_INDICATOR: u8 = 0x8F;
const TAIL_INDICATOR: u8 = 0x91;
const EXTRA_INDICATOR: u8 = 0x92;

/// The lowest byte the file's terminator may be.
const MIN_TERMINATOR: u8 = 0x89;

/// What ends an event's legacy tail - the same byte as `DATA_INDICATOR`, reused for a
/// different purpose, going by the real files this was reverse-engineered from.
const LEGACY_TAIL_TERMINATOR: u8 = 0x8F;

/// What follows a legacy event's integer list when the event carries the modern tail.
const MODERN_BLOCK_INDICATOR: u8 = 0x90;

/// The tail some events carry after their first `0x91` marker.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct CommonEventTail<'a> {
    /// Unknown string, preserved.
    pub unknown10: Bytes<'a>,
    /// Unknown value, preserved.
    pub unknown12: u32,
}

/// What follows an event's `DATA_INDICATOR` - it differs between format generations.
///
/// The pre-magic generation (no later than the 2nd WOLF RPG Editor Contest, 2010) carries one
/// more integer list in place of everything the modern format holds from `unknown7` on -
/// reverse-engineered from real 1st-contest games, since no reference source covers this era.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum EventTail<'a> {
    /// The modern shape: a fixed 29-byte block, a fixed block of 100 strings, a tail marker, an
    /// unknown string, and an optional extra block.
    Modern {
        /// A fixed 29-byte block.
        unknown7: Bytes<'a>,
        /// A fixed block of exactly 100 strings.
        #[cfg_attr(feature = "serde", serde(with = "crate::rpg::serde_impl::fixed_strings"))]
        unknown8: Box<[Bytes<'a>; UNKNOWN8_COUNT]>,
        /// Unknown string after the first tail marker.
        unknown9: Bytes<'a>,
        /// Present only when the event carries the optional extra block.
        extra: Option<CommonEventTail<'a>>,
    },
    /// The pre-magic generation's shape.
    Legacy {
        /// Unknown integer list, in place of everything the modern format carries from
        /// `unknown7` on.
        unknown7: Vec<u32>,
    },
}

/// One common event.
///
/// Most of this is preserved rather than understood: Wolf writes a great deal of editor state
/// into these records, and only the name, the description and the commands have known meaning.
/// Everything else is kept verbatim so the file can be written back.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct CommonEvent<'a> {
    /// The event's id.
    pub id: u32,
    /// Unknown leading field.
    pub unknown1: u32,
    /// Seven unknown bytes.
    pub unknown2: Bytes<'a>,
    /// The event's name.
    pub name: Bytes<'a>,
    /// What the event does.
    pub commands: Vec<Command<'a>>,
    /// Unknown string between the commands and the description.
    pub unknown11: Bytes<'a>,
    /// The event's description.
    pub description: Bytes<'a>,
    /// Unknown string list.
    pub unknown3: Vec<Bytes<'a>>,
    /// Unknown byte run.
    pub unknown4: Bytes<'a>,
    /// Unknown list of string lists.
    pub unknown5: Vec<Vec<Bytes<'a>>>,
    /// Unknown list of integer lists.
    pub unknown6: Vec<Vec<u32>>,
    /// Everything after `DATA_INDICATOR`'s `unknown6`, which differs by format generation.
    pub tail: EventTail<'a>,
}

impl<'a> CommonEvent<'a> {
    /// Strip the Wolf 3.5 Pro protection layer from this event's description.
    ///
    /// Pro salts the description with ASCII control characters, which come back out only when the
    /// file is re-written - so this is the half of unprotecting that needs a writer. Line breaks
    /// are kept; everything else below `0x20` goes. UberWolf's `FixPro35Description`.
    pub fn fix_pro35_description(&mut self) {
        self.description = self.description.without_pro35_salt();
    }
    /// Read one common event.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data, and [`WolfError::Malformed`] for any of
    /// the four marker bytes that do not match.
    pub fn parse(cursor: &mut Cursor<'a>, v35: bool, legacy: bool) -> Result<Self, WolfError> {
        cursor.expect_u8(HEADER_INDICATOR, "common event header indicator")?;

        let id = cursor.u32()?;
        let unknown1 = cursor.u32()?;
        let unknown2 = Bytes::from(cursor.bytes(7)?);
        let name = cursor.read_str()?.into();

        let command_count = cursor.u32()? as usize;
        let commands = (0..command_count)
            .map(|_| Command::parse(cursor, v35))
            .collect::<Result<_, _>>()?;

        let unknown11 = cursor.read_str()?.into();
        let description = cursor.read_str()?.into();

        cursor.expect_u8(DATA_INDICATOR, "common event data indicator")?;

        let unknown3 = cursor.read_string_array()?.into_iter().map(Bytes::from).collect();
        let unknown4 = Bytes::from(cursor.read_byte_array()?);

        let count = cursor.u32()? as usize;
        let unknown5 = (0..count)
            .map(|_| {
                cursor
                    .read_string_array()
                    .map(|list| list.into_iter().map(Bytes::from).collect())
            })
            .collect::<Result<_, _>>()?;

        let count = cursor.u32()? as usize;
        let unknown6 = (0..count).map(|_| cursor.read_int_array()).collect::<Result<_, _>>()?;

        // A file without the magic is the pre-magic generation, but its events still come in both
        // shapes: the legacy one ends right after its integer list, the modern one carries on
        // from a `0x90` that sits where the legacy terminator would. The modern 29-byte block is
        // that integer list (five entries) plus the `0x90` and a `u32`.
        let tail = if legacy {
            let at = cursor.offset();
            let unknown7 = cursor.read_int_array()?;
            let offset = cursor.offset() as u32;
            match cursor.u8()? {
                LEGACY_TAIL_TERMINATOR => EventTail::Legacy { unknown7 },
                MODERN_BLOCK_INDICATOR => {
                    if 4usize.saturating_add(unknown7.len().saturating_mul(4)) >= UNKNOWN7_SIZE {
                        return Err(WolfError::Malformed {
                            what: "common event legacy modern tail",
                            offset,
                        });
                    }
                    cursor.seek(at)?;
                    Self::parse_modern_tail(cursor)?
                }
                _ => {
                    return Err(WolfError::Malformed {
                        what: "common event legacy tail terminator",
                        offset,
                    });
                }
            }
        } else {
            Self::parse_modern_tail(cursor)?
        };

        Ok(Self {
            id,
            unknown1,
            unknown2,
            name,
            commands,
            unknown11,
            description,
            unknown3,
            unknown4,
            unknown5,
            unknown6,
            tail,
        })
    }

    /// Read the modern tail: the fixed 29-byte block, the 100 strings, and what follows them.
    fn parse_modern_tail(cursor: &mut Cursor<'a>) -> Result<EventTail<'a>, WolfError> {
        let unknown7 = Bytes::from(cursor.bytes(UNKNOWN7_SIZE)?);

        // Exactly 100 strings, with no count in front of them.
        let mut unknown8: Box<[Bytes<'a>; UNKNOWN8_COUNT]> = Box::new(core::array::from_fn(|_| Bytes::default()));
        for slot in &mut *unknown8 {
            *slot = cursor.read_str()?.into();
        }

        cursor.expect_u8(TAIL_INDICATOR, "common event tail indicator")?;
        let unknown9 = cursor.read_str()?.into();

        // The record can end here, or carry one more block.
        let offset = cursor.offset() as u32;
        let extra = match cursor.u8()? {
            TAIL_INDICATOR => None,
            EXTRA_INDICATOR => {
                let extra_string = cursor.read_str()?.into();
                let extra_value = cursor.u32()?;
                cursor.expect_u8(EXTRA_INDICATOR, "common event extra terminator")?;
                Some(CommonEventTail {
                    unknown10: extra_string,
                    unknown12: extra_value,
                })
            }
            _ => {
                return Err(WolfError::Malformed {
                    what: "common event tail indicator",
                    offset,
                });
            }
        };

        Ok(EventTail::Modern {
            unknown7,
            unknown8,
            unknown9,
            extra,
        })
    }

    fn validate(&self, v35: bool, legacy: bool) -> Result<(), WolfError> {
        WolfError::require(self.unknown2.len() == 7, "common event: `unknown2` is not 7 bytes")?;
        match &self.tail {
            EventTail::Modern { unknown7, .. } => {
                WolfError::require(
                    unknown7.len() == UNKNOWN7_SIZE,
                    "common event: `unknown7` is not 29 bytes",
                )?;
                if legacy {
                    let count = u32::from_le_bytes([unknown7[0], unknown7[1], unknown7[2], unknown7[3]]) as usize;
                    let indicator_at = 4usize.checked_add(count.saturating_mul(4));
                    WolfError::require(
                        indicator_at.and_then(|at| unknown7.get(at)).copied() == Some(MODERN_BLOCK_INDICATOR),
                        "common event: legacy modern tail `unknown7` lacks 0x90 indicator after its int list",
                    )?;
                }
            }
            EventTail::Legacy { .. } => {
                WolfError::require(legacy, "common event: a legacy tail in a file that is not legacy")?;
            }
        }
        self.commands.iter().try_for_each(|command| command.validate(v35))
    }

    /// Write one common event back.
    pub fn dump(&self, sink: &mut Sink, v35: bool) {
        sink.u8(HEADER_INDICATOR);

        sink.u32(self.id);
        sink.u32(self.unknown1);
        sink.bytes(&self.unknown2);
        sink.write_str(&self.name);

        sink.u32(self.commands.len() as u32);
        for command in &self.commands {
            command.dump(sink, v35);
        }

        sink.write_str(&self.unknown11);
        sink.write_str(&self.description);

        sink.u8(DATA_INDICATOR);

        sink.write_string_array(&self.unknown3);
        sink.write_byte_array(&self.unknown4);

        sink.u32(self.unknown5.len() as u32);
        for list in &self.unknown5 {
            sink.write_string_array(list);
        }

        sink.u32(self.unknown6.len() as u32);
        for list in &self.unknown6 {
            sink.write_int_array(list);
        }

        match &self.tail {
            EventTail::Modern {
                unknown7,
                unknown8,
                unknown9,
                extra,
            } => {
                sink.bytes(unknown7);

                for text in &**unknown8 {
                    sink.write_str(text);
                }

                sink.u8(TAIL_INDICATOR);
                sink.write_str(unknown9);

                match extra {
                    None => sink.u8(TAIL_INDICATOR),
                    Some(tail) => {
                        sink.u8(EXTRA_INDICATOR);
                        sink.write_str(&tail.unknown10);
                        sink.u32(tail.unknown12);
                        sink.u8(EXTRA_INDICATOR);
                    }
                }
            }
            EventTail::Legacy { unknown7 } => {
                sink.write_int_array(unknown7);
                sink.u8(LEGACY_TAIL_TERMINATOR);
            }
        }
    }
}

/// A parsed `CommonEvent.dat`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct CommonEvents<'a> {
    /// Whether the file's text is UTF-8 rather than Shift-JIS, as its magic declared.
    pub is_utf8: bool,
    /// Whether this file predates the magic this format later grew - see [`EventTail`].
    pub legacy: bool,
    /// The format version.
    pub version: u8,
    /// The events, in order.
    pub events: Vec<CommonEvent<'a>>,
    /// The file's final byte, preserved because it varies.
    pub terminator: u8,
}

impl<'a> CommonEvents<'a> {
    /// Strip the Wolf 3.5 Pro protection layer from every event's description.
    ///
    /// The result only reaches disk once the events are dumped again; see
    /// [`CommonEvent::fix_pro35_description`].
    pub fn fix_pro35_descriptions(&mut self) {
        for event in &mut self.events {
            event.fix_pro35_description();
        }
    }
    /// Parse a decoded `CommonEvent.dat`.
    ///
    /// The LZ4 layer, if this version has one, has already been undone by
    /// [`Decoded`](crate::rpg::coder::Decoded).
    ///
    /// # Errors
    ///
    /// [`WolfError::BadMagic`], [`WolfError::Truncated`], [`WolfError::Malformed`] for a
    /// terminator below `0x89`, and [`WolfError::TrailingBytes`] if anything is left over.
    pub fn parse(cursor: &mut Cursor<'a>) -> Result<Self, WolfError> {
        // The oldest generation this crate can open (no later than the 2nd contest) never grew
        // this magic at all - the file opens straight on the version byte instead.
        let legacy = !cursor.has_magic(&MAGIC);
        if !legacy {
            cursor.verify_magic(&MAGIC)?;
        } else if cursor.is_utf8() {
            return Err(WolfError::BadMagic);
        }
        let is_utf8 = cursor.is_utf8();

        let version = cursor.u8()?;
        let v35 = VERSIONS_V35.contains(&version);

        let count = cursor.u32()? as usize;
        let events = (0..count)
            .map(|_| CommonEvent::parse(cursor, v35, legacy))
            .collect::<Result<_, _>>()?;

        let offset = cursor.offset() as u32;
        let terminator = cursor.u8()?;
        if terminator < MIN_TERMINATOR {
            return Err(WolfError::Malformed {
                what: "common event file terminator",
                offset,
            });
        }

        if !cursor.is_empty() {
            return Err(WolfError::TrailingBytes {
                remaining: cursor.remaining() as u32,
            });
        }

        Ok(Self {
            is_utf8,
            legacy,
            version,
            events,
            terminator,
        })
    }

    /// Check that [`CommonEvents::dump`] can write these events so that they read back as they are.
    /// Worth calling on anything edited: `dump` itself writes whatever it is given.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first field that does not fit the format.
    pub fn validate(&self) -> Result<(), WolfError> {
        WolfError::require(
            !(self.legacy && self.is_utf8),
            "common events: a legacy file has no magic to carry `is_utf8`",
        )?;
        WolfError::require(
            self.terminator >= MIN_TERMINATOR,
            "common events: `terminator` is below 0x89",
        )?;
        let v35 = VERSIONS_V35.contains(&self.version);
        self.events
            .iter()
            .try_for_each(|event| event.validate(v35, self.legacy))
    }

    /// Write the file back out, as the decoded binary bytes - the same wire format
    /// [`Decoded::load`](crate::rpg::coder::Decoded::load) undid, not text of any kind.
    ///
    /// Neither the encryption nor the Wolf 3.5 LZ4 layer is re-applied.
    #[must_use]
    pub fn dump(&self) -> Vec<u8> {
        let mut sink = Sink::with_capacity(64 * 1024, self.is_utf8);
        self.write(&mut sink);
        sink.into_vec()
    }

    /// Write the file into an existing sink.
    pub fn write(&self, sink: &mut Sink) {
        if !self.legacy {
            sink.write_magic(&MAGIC);
        }
        sink.u8(self.version);

        let v35 = VERSIONS_V35.contains(&self.version);

        sink.u32(self.events.len() as u32);
        for event in &self.events {
            event.dump(sink, v35);
        }

        sink.u8(self.terminator);
    }
}
