//! Read tiles and events from a `MapData/*.mps` file with [`Map::parse`].
//! Each event has pages. Walk their commands to find text shown to the player.
//!
//! ```no_run
//! use fenriir::rpg::{coder::{Decoded, FileType}, map::Map};
//!
//! let bytes = std::fs::read("Map001.mps")?;
//! let file = Decoded::load(&bytes, FileType::Map, None)?;
//! let map = Map::parse(&mut file.cursor())?;
//! for event in &map.events {
//!     for page in &event.pages {
//!         for command in &page.commands {
//!             println!("Event {}: {} text fields", event.id, command.displayed_text().len());
//!         }
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    error::WolfError,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Magic, Sink},
        command::{Command, RouteCommand},
    },
};
use alloc::vec::Vec;

/// A map file's magic. Byte 16 becomes `0x55` when its text is UTF-8.
pub const MAGIC: Magic = Magic {
    bytes: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x57, 0x4F, 0x4C, 0x46, 0x4D, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ],
    utf8_index: 16,
};

/// The version from which everything after the 25-byte header is LZ4-packed.
pub const VERSION_PACKED: u32 = 0x65;
/// The version from which maps carry a layer count and commands carry Wolf 3.5's trailing blob.
pub const VERSION_V35: u32 = 0x67;

/// Layers a map has before the count became explicit.
const DEFAULT_LAYERS: u32 = 3;

/// The byte introducing another event, and the one ending the list.
const EVENT_INDICATOR: u8 = 0x6F;
const MAP_TERMINATOR: u8 = 0x66;

/// The byte introducing another page, and the one ending the list.
const PAGE_INDICATOR: u8 = 0x79;
const EVENT_TERMINATOR: u8 = 0x70;

/// The byte that ends a page.
const PAGE_TERMINATOR: u8 = 0x7A;

/// Bytes of a page's condition block, which is kept verbatim.
const CONDITIONS_SIZE: usize = 1 + 4 + 4 * 4 + 4 * 4;
/// Bytes of a page's movement block, likewise.
const MOVEMENT_SIZE: usize = 4;

/// One page of an event - a set of commands with the conditions under which they run.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Page<'a> {
    /// Unknown leading field, preserved.
    pub unknown1: u32,
    /// The graphic this page shows, as raw bytes.
    pub graphic_name: Bytes<'a>,
    /// Which way the graphic faces.
    pub graphic_direction: u8,
    /// Which animation frame it uses.
    pub graphic_frame: u8,
    /// How opaque it is.
    pub graphic_opacity: u8,
    /// How it blends.
    pub graphic_render_mode: u8,
    /// The condition block, kept verbatim.
    pub conditions: Bytes<'a>,
    /// The movement block, kept verbatim.
    pub movement: Bytes<'a>,
    /// Page flags.
    pub flags: u8,
    /// Movement-route flags.
    pub route_flags: u8,
    /// The page's movement route.
    pub route: Vec<RouteCommand>,
    /// The commands this page runs.
    pub commands: Vec<Command<'a>>,
    /// Feature bits. A value above 3 means a transfer byte follows.
    pub features: u32,
    /// Which shadow graphic to draw.
    pub shadow_graphic_num: u8,
    /// Collision box width.
    pub collision_width: u8,
    /// Collision box height.
    pub collision_height: u8,
    /// Present only when `features > 3`.
    pub page_transfer: Option<u8>,
}

impl<'a> Page<'a> {
    /// Read one page. The `0x79` byte introducing it has already been consumed.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data, and [`WolfError::Malformed`] if the page
    /// does not end with `0x7A`.
    pub fn parse(cursor: &mut Cursor<'a>, v35: bool) -> Result<Self, WolfError> {
        let unknown1 = cursor.u32()?;
        let graphic_name = cursor.read_str()?.into();
        let graphic_direction = cursor.u8()?;
        let graphic_frame = cursor.u8()?;
        let graphic_opacity = cursor.u8()?;
        let graphic_render_mode = cursor.u8()?;

        let conditions = Bytes::from(cursor.bytes(CONDITIONS_SIZE)?);
        let movement = Bytes::from(cursor.bytes(MOVEMENT_SIZE)?);

        let flags = cursor.u8()?;
        let route_flags = cursor.u8()?;

        let route_count = cursor.u32()? as usize;
        let route = (0..route_count)
            .map(|_| RouteCommand::parse(cursor))
            .collect::<Result<_, _>>()?;

        let command_count = cursor.u32()? as usize;
        let commands = (0..command_count)
            .map(|_| Command::parse(cursor, v35))
            .collect::<Result<_, _>>()?;

        let features = cursor.u32()?;
        let shadow_graphic_num = cursor.u8()?;
        let collision_width = cursor.u8()?;
        let collision_height = cursor.u8()?;

        let page_transfer = if features > 3 { Some(cursor.u8()?) } else { None };

        cursor.expect_u8(PAGE_TERMINATOR, "page terminator")?;

        Ok(Self {
            unknown1,
            graphic_name,
            graphic_direction,
            graphic_frame,
            graphic_opacity,
            graphic_render_mode,
            conditions,
            movement,
            flags,
            route_flags,
            route,
            commands,
            features,
            shadow_graphic_num,
            collision_width,
            collision_height,
            page_transfer,
        })
    }

    pub(crate) fn validate(&self, v35: bool) -> Result<(), WolfError> {
        WolfError::require(
            self.conditions.len() == CONDITIONS_SIZE,
            "page: `conditions` is not 37 bytes",
        )?;
        WolfError::require(self.movement.len() == MOVEMENT_SIZE, "page: `movement` is not 4 bytes")?;
        WolfError::require(
            self.page_transfer.is_some() == (self.features > 3),
            "page: `page_transfer` goes with `features` above 3, and only with them",
        )?;
        self.route.iter().try_for_each(RouteCommand::validate)?;
        self.commands.iter().try_for_each(|command| command.validate(v35))
    }

    /// Write one page back, including the `0x79` byte that introduces it.
    pub fn dump(&self, sink: &mut Sink, v35: bool) {
        sink.u8(PAGE_INDICATOR);

        sink.u32(self.unknown1);
        sink.write_str(&self.graphic_name);
        sink.u8(self.graphic_direction);
        sink.u8(self.graphic_frame);
        sink.u8(self.graphic_opacity);
        sink.u8(self.graphic_render_mode);

        sink.bytes(&self.conditions);
        sink.bytes(&self.movement);

        sink.u8(self.flags);
        sink.u8(self.route_flags);

        sink.u32(self.route.len() as u32);
        for step in &self.route {
            step.dump(sink);
        }

        sink.u32(self.commands.len() as u32);
        for command in &self.commands {
            command.dump(sink, v35);
        }

        sink.u32(self.features);
        sink.u8(self.shadow_graphic_num);
        sink.u8(self.collision_width);
        sink.u8(self.collision_height);

        if let Some(transfer) = self.page_transfer {
            sink.u8(transfer);
        }

        sink.u8(PAGE_TERMINATOR);
    }
}

/// An event placed on a map.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Event<'a> {
    /// The event's id.
    pub id: u32,
    /// Its name, as raw bytes.
    pub name: Bytes<'a>,
    /// Its tile x coordinate.
    pub x: u32,
    /// Its tile y coordinate.
    pub y: u32,
    /// Its pages, in order.
    pub pages: Vec<Page<'a>>,
}

impl<'a> Event<'a> {
    const MAGIC1: [u8; 4] = [0x39, 0x30, 0x00, 0x00];
    const MAGIC2: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

    /// Read one event. The `0x6F` byte introducing it has already been consumed.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`], or [`WolfError::Malformed`] if a magic, the page count or the
    /// terminator does not match.
    pub fn parse(cursor: &mut Cursor<'a>, v35: bool) -> Result<Self, WolfError> {
        cursor.expect(&Self::MAGIC1, "event magic")?;

        let id = cursor.u32()?;
        let name = cursor.read_str()?.into();
        let x = cursor.u32()?;
        let y = cursor.u32()?;
        let page_count = cursor.u32()? as usize;

        cursor.expect(&Self::MAGIC2, "event second magic")?;

        let mut pages = Vec::with_capacity(cursor.capacity_for::<Page<'_>>(page_count));
        let indicator = loop {
            let offset = cursor.offset() as u32;
            let indicator = cursor.u8()?;
            if indicator != PAGE_INDICATOR {
                break (indicator, offset);
            }
            pages.push(Page::parse(cursor, v35)?);
        };

        if pages.len() != page_count {
            return Err(WolfError::Malformed {
                what: "event page count",
                offset: indicator.1,
            });
        }
        if indicator.0 != EVENT_TERMINATOR {
            return Err(WolfError::Malformed {
                what: "event terminator",
                offset: indicator.1,
            });
        }

        Ok(Self { id, name, x, y, pages })
    }

    /// Write one event back, including the `0x6F` byte that introduces it.
    pub fn dump(&self, sink: &mut Sink, v35: bool) {
        sink.u8(EVENT_INDICATOR);
        sink.bytes(&Self::MAGIC1);

        sink.u32(self.id);
        sink.write_str(&self.name);
        sink.u32(self.x);
        sink.u32(self.y);
        sink.u32(self.pages.len() as u32);

        sink.bytes(&Self::MAGIC2);

        for page in &self.pages {
            page.dump(sink, v35);
        }

        sink.u8(EVENT_TERMINATOR);
    }
}

/// A parsed map.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Map<'a> {
    /// Whether the map's text is UTF-8 rather than Shift-JIS, as its magic declared.
    pub is_utf8: bool,
    /// Whether the file carries no magic: a Wolf 2.x map, whose crypt header replaced it, so the
    /// payload decrypts to a plain 3.0 map minus the first 20 bytes.
    pub legacy: bool,
    /// The format version.
    pub version: u32,
    /// Unknown byte following the version, preserved.
    pub unknown2: u8,
    /// Unknown string, preserved.
    pub unknown3: Bytes<'a>,
    /// Which tileset the map draws with.
    pub tileset_id: u32,
    /// Width in tiles.
    pub width: u32,
    /// Height in tiles.
    pub height: u32,
    /// Unknown field, present from [`VERSION_V35`].
    pub unknown4: Option<u32>,
    /// How many tile layers the map has.
    pub layers: u32,
    /// The tile data: `width * height * layers` little-endian `u32`s, or empty when the map
    /// stores none.
    pub tiles: Bytes<'a>,
    /// The events placed on the map.
    pub events: Vec<Event<'a>>,
}

impl<'a> Map<'a> {
    /// Parse a map from a decoded file.
    ///
    /// # Errors
    ///
    /// [`WolfError::BadMagic`] if this is not a map, [`WolfError::Truncated`] if it ends early,
    /// [`WolfError::Malformed`] for a bad terminator or a mismatched count, and
    /// [`WolfError::TrailingBytes`] if anything is left over.
    pub fn parse(cursor: &mut Cursor<'a>) -> Result<Self, WolfError> {
        let legacy = !cursor.has_magic(&MAGIC);
        if !legacy {
            cursor.verify_magic(&MAGIC)?;
        } else if cursor.is_utf8() {
            return Err(WolfError::BadMagic);
        }
        let is_utf8 = cursor.is_utf8();

        let version = cursor.u32()?;
        let unknown2 = cursor.u8()?;
        let unknown3 = cursor.read_str()?.into();

        let tileset_id = cursor.u32()?;
        let width = cursor.u32()?;
        let height = cursor.u32()?;
        let event_count = cursor.u32()? as usize;

        // Wolf 3.5 made the layer count explicit and added a per-command trailing blob.
        let v35 = version >= VERSION_V35;
        let (unknown4, layers) = if v35 {
            (Some(cursor.u32()?), cursor.u32()?)
        } else {
            (None, DEFAULT_LAYERS)
        };

        // In UTF-8 files a leading -1 stands in for the tile block.
        let mut has_tiles = true;
        if cursor.is_utf8() {
            let at = cursor.offset();
            if cursor.u32()? == u32::MAX {
                has_tiles = false;
            } else {
                cursor.seek(at)?;
            }
        }

        let tiles = if has_tiles {
            let count = (width as usize)
                .checked_mul(height as usize)
                .and_then(|n| n.checked_mul(layers as usize))
                .and_then(|n| n.checked_mul(4))
                .ok_or_else(|| WolfError::Malformed {
                    what: "map dimensions",
                    offset: cursor.offset() as u32,
                })?;
            Bytes::from(cursor.bytes(count)?)
        } else {
            Bytes::default()
        };

        let mut events = Vec::with_capacity(cursor.capacity_for::<Event<'_>>(event_count));
        let (indicator, offset) = loop {
            let offset = cursor.offset() as u32;
            let indicator = cursor.u8()?;
            if indicator != EVENT_INDICATOR {
                break (indicator, offset);
            }
            events.push(Event::parse(cursor, v35)?);
        };

        if events.len() != event_count {
            return Err(WolfError::Malformed {
                what: "map event count",
                offset,
            });
        }
        if indicator != MAP_TERMINATOR {
            return Err(WolfError::Malformed {
                what: "map terminator",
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
            unknown2,
            unknown3,
            tileset_id,
            width,
            height,
            unknown4,
            layers,
            tiles,
            events,
        })
    }

    /// Check that [`Map::dump`] can write this map so that it reads back as it is. Worth calling on
    /// anything edited: `dump` itself writes whatever it is given.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first field that does not fit the format.
    pub fn validate(&self) -> Result<(), WolfError> {
        WolfError::require(
            !(self.legacy && self.is_utf8),
            "map: a legacy map has no magic to carry `is_utf8`",
        )?;
        let v35 = self.version >= VERSION_V35;
        WolfError::require(
            v35 || self.layers == DEFAULT_LAYERS,
            "map: only Wolf 3.5 maps have a layer count other than 3",
        )?;
        WolfError::require(
            self.unknown4.is_some() == v35,
            "map: `unknown4` is present iff version is Wolf 3.5 or later",
        )?;

        let expected = [self.height, self.layers, 4]
            .into_iter()
            .try_fold(self.width as usize, |size, factor| size.checked_mul(factor as usize));
        WolfError::require(
            Some(self.tiles.len()) == expected || (self.is_utf8 && self.tiles.is_empty()),
            "map: `tiles` does not hold width * height * layers values",
        )?;
        WolfError::require(
            !(self.is_utf8 && self.tiles.starts_with(&[0xFF, 0xFF, 0xFF, 0xFF])),
            "map: a UTF-8 map's tile block cannot begin with 0xFFFFFFFF (the no-tiles marker)",
        )?;

        if self.legacy && self.version == 0 && self.unknown2 == 0 {
            let mut prefix = Sink::with_capacity(MAGIC.bytes.len() + 16, false);
            prefix.u32(self.version);
            prefix.u8(self.unknown2);
            prefix.write_str(&self.unknown3);
            prefix.u32(self.tileset_id);
            prefix.u32(self.width);
            prefix.u32(self.height);
            prefix.u32(self.events.len() as u32);
            WolfError::require(
                MAGIC.check(&prefix.into_vec()).is_none(),
                "map: a legacy map's header cannot start with the map magic",
            )?;
        }

        self.events
            .iter()
            .flat_map(|event| &event.pages)
            .try_for_each(|page| page.validate(v35))
    }

    /// Write the map back out, as the decoded binary bytes - the same wire format
    /// [`Decoded::load`](crate::rpg::coder::Decoded::load) undid, not text of any kind.
    ///
    /// Re-encryption and the Wolf 3.5 LZ4 layer are not applied.
    #[must_use]
    pub fn dump(&self) -> Vec<u8> {
        let mut sink = Sink::with_capacity(self.tiles.len() + 4096, self.is_utf8);
        self.write(&mut sink);
        sink.into_vec()
    }

    /// Write the map into an existing sink.
    pub fn write(&self, sink: &mut Sink) {
        if !self.legacy {
            sink.write_magic(&MAGIC);
        }

        sink.u32(self.version);
        sink.u8(self.unknown2);
        sink.write_str(&self.unknown3);

        sink.u32(self.tileset_id);
        sink.u32(self.width);
        sink.u32(self.height);
        sink.u32(self.events.len() as u32);

        let v35 = self.version >= VERSION_V35;
        if v35 {
            sink.u32(self.unknown4.unwrap_or(0));
            sink.u32(self.layers);
        }

        // A UTF-8 map with no tile block writes -1 where the tiles would be.
        if sink.is_utf8() && self.tiles.is_empty() {
            sink.u32(u32::MAX);
        } else {
            sink.bytes(&self.tiles);
        }

        for event in &self.events {
            event.dump(sink, v35);
        }

        sink.u8(MAP_TERMINATOR);
    }
}
