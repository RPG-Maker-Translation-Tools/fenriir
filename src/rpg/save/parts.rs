//! The records a save is made of, in file order.
//!
//! Almost none of these have a known meaning. They are named after the numbers they were found
//! under - `v3_21` is a run of 19 `u32`s, the 3rd to the 21st the game reads - which is what
//! Sinflower's WolfSave called them, and what to rename once one is understood. Where a field
//! only exists from some file version on, the condition says which; it is left at its default in
//! a save from before that.

use super::wire::{Block, List8, List16, List32, Text16, Text32, Wire, wire_struct};
use crate::{
    error::WolfError,
    rpg::coder::{Cursor, Sink},
};
use alloc::vec::Vec;

wire_struct! {
    /// One run inside a [`Part1Block`]. (WolfSave: `SavePart1_1_1_1`.)
    pub struct Part1Run(version) {
        v1: u8,
        values: List8<u32>,
        flags: List8<u8>,
    }
}

wire_struct! {
    /// (WolfSave: `SavePart1_1_1`.)
    pub struct Part1Block(version) {
        v1_6: [u8; 6],
        runs: List32<Part1Run>,
    }
}

wire_struct! {
    /// (WolfSave: `SavePart1_1`, which `Part4` also opens with.)
    pub struct Part1Entry(version) {
        v1_4: [u32; 4],
        v5: u8,
        v6: u32,
        name: Text16,
        v7_10: [u16; 4],
        v11: u8,
        v12: u8,
        block1: Part1Block,
        block2: Part1Block,
        v13_18: [u16; 6],
        v19_21: [u8; 3],
        values: List32<u32>,
        v23_24: [u8; 2] => version >= 0x70,
        v25_28: [u32; 4] => version >= 0x73,
        v29: u32 => version >= 0x78,
        v30_32: [u32; 3] => version >= 0x85,
        texts: List16<Text16> => version >= 0x8A,
        v34: u32 => version >= 0x8A,
        v35: u8 => version >= 0x8A,
        v36: u32 => version >= 0x8A,
        v37: u32 => version >= 0x8A,
        v38: u32 => version >= 0x8B,
        v39: u32 => version >= 0x8C,
    }
}

/// How many strings [`Part1`] opens with, which only the file version says: 7, then 15 from
/// version 0x73, then 31 from 0x8A.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize), serde(transparent))]
pub struct VersionedTexts(pub Vec<Text32>);

impl VersionedTexts {
    const fn count(version: u16) -> usize {
        match version {
            0x8A.. => 31,
            0x73.. => 15,
            _ => 7,
        }
    }
}

impl Wire for VersionedTexts {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        (0..Self::count(version))
            .map(|_| Text32::read(cursor, version))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        // Always exactly as many as the version has, so the file stays aligned.
        let missing = Text32::default();
        for index in 0..Self::count(version) {
            self.0.get(index).unwrap_or(&missing).write(sink, version);
        }
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        WolfError::require(
            self.0.len() <= Self::count(version),
            "save: more opening texts than the version has",
        )?;
        self.0.iter().try_for_each(|text| text.validate(version))
    }
}

/// A table of `rows x cols` triples, or the `-1` the game writes in its place.
///
/// The game reads the next `u32`, and when it is not `-1` goes back and reads the table with it.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Grid {
    /// The first dimension.
    pub rows: u32,
    /// The second.
    pub cols: u32,
    /// `3 * rows * cols` numbers, or `None` for the `-1` marker.
    pub cells: Option<Vec<u32>>,
}

impl Wire for Grid {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let rows = cursor.u32()?;
        let cols = cursor.u32()?;

        let here = cursor.offset();
        if cursor.u32()? == u32::MAX {
            return Ok(Self {
                rows,
                cols,
                cells: None,
            });
        }
        cursor.seek(here)?;

        // The product is checked against what is left before anything is allocated.
        let count = u64::from(rows)
            .checked_mul(u64::from(cols))
            .and_then(|cells| cells.checked_mul(3))
            .filter(|&count| count <= cursor.remaining() as u64)
            .ok_or(WolfError::Truncated { what: "grid" })?;
        let cells = (0..count)
            .map(|_| u32::read(cursor, version))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            rows,
            cols,
            cells: Some(cells),
        })
    }

    fn write(&self, sink: &mut Sink, _version: u16) {
        sink.u32(self.rows);
        sink.u32(self.cols);
        match &self.cells {
            Some(cells) => cells.iter().for_each(|cell| sink.u32(*cell)),
            None => sink.u32(u32::MAX),
        }
    }

    fn validate(&self, _version: u16) -> Result<(), WolfError> {
        let Some(cells) = &self.cells else { return Ok(()) };
        let wanted = (u64::from(self.rows) * u64::from(self.cols)).checked_mul(3);
        WolfError::require(
            wanted == Some(cells.len() as u64),
            "save grid: `cells` does not hold `3 * rows * cols` numbers",
        )?;
        WolfError::require(
            cells.first() != Some(&u32::MAX),
            "save grid: a first cell of -1 reads back as no cells",
        )
    }
}

wire_struct! {
    /// The first record after the header.
    pub struct Part1(version) {
        v1: u32,
        v2: u32,
        v3: u32,
        grid: Grid => version >= 0x69,
        name: Text32,
        texts: VersionedTexts,
        values: List32<u32> => version >= 0x64,
        values_old: List32<u8> => version < 0x64,
        entries: List32<Part1Entry>,
        v9_19: [u32; 11] => version >= 0x72,
        values2: List32<u32>,
    }
}

wire_struct! {
    /// A long run of settings. Most of its 120-odd fields are plain numbers.
    pub struct Part2(version) {
        v1: u8,
        v2: u8,
        v3_21: [u32; 19],
        v22_24: [u16; 3],
        v25: u32,
        v26_28: [u16; 3],
        v29_37: [u32; 9],
        v38: u8,
        v39: u16,
        v40_41: [u32; 2],
        v42_45: [u16; 4],
        v46_48: [u32; 3],
        v49: u8,
        v50: u32 => version <= 96,
        v51: u32,
        v52_53: [u32; 2] => version >= 98,
        v54_55: [u32; 2] => version >= 100,
        v56: u8 => version >= 100,
        texts1: List32<Text32> => version >= 100,
        values1: List32<u32> => version >= 100,
        v59_63: [u32; 5] => version >= 100,
        v64_69: [u32; 6] => version >= 101,
        v70: u16 => version >= 102,
        text1: Text16 => version >= 103,
        text2: Text16 => version >= 103,
        v71: u32 => version >= 104,
        v72_74: [u32; 3] => version >= 106,
        text3: Text16 => version >= 108,
        v75_77: [u32; 3] => version >= 108,
        text4: Text16 => version >= 108,
        v78_80: [u32; 3] => version >= 108,
        text5: Text16 => version >= 109,
        text6: Text16 => version >= 109,
        v81: u8 => version >= 109,
        v82: u8 => version >= 110,
        text7: Text16 => version >= 119,
        text8: Text16 => version >= 119,
        text9: Text16 => version >= 119,
        v83: u32 => version >= 121,
        v84: u32 => version >= 122,
        v85: u32 => version >= 124,
        v86: u32 => version >= 126,
        v87: u32 => version >= 128,
        v88_89: [u32; 2] => version >= 129,
        v90: u32 => version >= 130,
        v91: u32 => version >= 131,
        v92_95: [u32; 4] => version >= 132,
        v96: u8 => version >= 134,
        v97: u8 => version >= 136,
        v98_101: [u32; 4] => version >= 137,
        values2: [u32; 24] => version >= 137,
        v102_105: [u32; 4] => version >= 0x8A,
        text10: Text32 => version >= 0x8A,
        texts2: List32<Text32> => version >= 0x8A,
        v107_120: [u8; 14] => version >= 0x8D,
        table: Block<0x100> => version >= 0x8D,
        v121_122: [u8; 2] => version >= 0x8D,
        v123: u32 => version >= 0x8E,
        // Four bytes the Wolf 3.3x editor's saves (file version 0x92) add here. It is not known
        // how they split across versions 0x8F to 0x91, which is why `Save` reads only 0x92.
        v124_127: [u8; 4] => version >= 0x92,
    }
}

wire_struct! {
    /// Nested lists of numbers, strings and the counts that go with them.
    pub struct Part3(version) {
        v1: u32,
        groups: List32<List32<List8<u32>>>,
        lists: List32<List32<u32>>,
        texts_old: List32<Text16> => version < 0x6F,
        texts: List32<Text32> => version >= 0x6F,
        rows: List32<List8<u32>>,
        names_old: List32<List8<Text16>> => version < 0x6F,
        names: List32<List8<Text32>> => version >= 0x6F,
    }
}

wire_struct! {
    /// Opens with a [`Part1Entry`].
    pub struct Part4(version) {
        first: Part1Entry,
        entries: List32<Part1Entry>,
        v2: u8,
        v3: u8,
        values: List32<u32>,
        wide: List32<u64> => version >= 0x8A,
    }
}

wire_struct! {
    /// One item of [`Part5`]. (WolfSave: `SavePart5_1`.)
    pub struct Part5Item(version) {
        v1: u32,
        v2: u8,
        v3: u8,
        v4: u16,
        v5: u8,
        v6: u8,
        name: Text16,
        v7_18: [u32; 12],
        pairs: [u32; 6],
        v19_36: [u32; 18] => version >= 0x69,
        v37: u8 => version >= 0x6B,
        v38_39: [u8; 2] => version >= 0x72,
        quad1: [u32; 4] => version >= 0x72,
        quad2: [u32; 4] => version >= 0x72,
        v40_43: [u32; 4] => version >= 0x73,
        v44_48: [u32; 5] => version >= 0x74,
        v49_54: [u32; 6] => version >= 0x75,
        v55_60: [u32; 6] => version >= 0x73,
        v61_63: [u32; 3] => version >= 0x76,
        v64_69: [u32; 6] => version >= 0x81,
        v70_84: [u32; 15] => version >= 0x81,
        v85_89: [u32; 5] => version >= 0x87,
        lists: List32<List32<u32>> => version >= 0x89,
        v91_97: [u32; 7] => version >= 0x89,
    }
}

/// A `u16` that is a count of items - unless its top bit is set, in which case there are none and
/// the value means something else, which is kept as it was.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Part5 {
    /// The `u16` as read. Rewritten as `items.len()` when it is a count and there are items.
    pub flags: u16,
    /// The items, only present when the top bit of `flags` is clear.
    pub items: Vec<Part5Item>,
}

impl Wire for Part5 {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let flags = cursor.u16()?;
        let mut items = Vec::new();
        if flags & 0x8000 == 0 {
            for _ in 0..flags {
                items.push(Part5Item::read(cursor, version)?);
            }
        }
        Ok(Self { flags, items })
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        if self.flags & 0x8000 != 0 {
            sink.u16(self.flags);
            return;
        }

        let kept = self.items.len().min(0x7FFF);
        sink.u16(kept as u16);
        for item in &self.items[..kept] {
            item.write(sink, version);
        }
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        let limit = if self.flags & 0x8000 == 0 { 0x7FFF } else { 0 };
        WolfError::require(self.items.len() <= limit, "save part 5: more items than `flags` allows")?;
        self.items.iter().try_for_each(|item| item.validate(version))
    }
}

/// One entry of [`Part7`]: a tag, then a byte for tags below `0xFA` and a `u32` for the rest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum Part7Item {
    /// A tag below `0xFA` and its byte.
    Small {
        /// The tag.
        tag: u8,
        /// Its byte.
        value: u8,
    },
    /// A tag of `0xFA` or more and its `u32`.
    Large {
        /// The tag.
        tag: u8,
        /// Its value.
        value: u32,
    },
}

impl Wire for Part7Item {
    fn read(cursor: &mut Cursor<'_>, _version: u16) -> Result<Self, WolfError> {
        let tag = cursor.u8()?;
        Ok(if tag < 0xFA {
            Self::Small {
                tag,
                value: cursor.u8()?,
            }
        } else {
            Self::Large {
                tag,
                value: cursor.u32()?,
            }
        })
    }

    fn write(&self, sink: &mut Sink, _version: u16) {
        match *self {
            Self::Small { tag, value } => {
                sink.u8(tag);
                sink.u8(value);
            }
            Self::Large { tag, value } => {
                sink.u8(tag);
                sink.u32(value);
            }
        }
    }

    fn validate(&self, _version: u16) -> Result<(), WolfError> {
        let fits = match *self {
            Self::Small { tag, .. } => tag < 0xFA,
            Self::Large { tag, .. } => tag >= 0xFA,
        };
        WolfError::require(fits, "save part 7: a tag does not match the size of its value")
    }
}

/// The last record before the variable-length tail: a flag, and when it is `1`, a list.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Part7 {
    /// `1` when [`Part7::items`] follows.
    pub flag: u8,
    /// The list, empty unless `flag` is `1`.
    pub items: List32<Part7Item>,
}

impl Wire for Part7 {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let flag = cursor.u8()?;
        let items = if flag == 1 {
            List32::read(cursor, version)?
        } else {
            List32::default()
        };
        Ok(Self { flag, items })
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        sink.u8(self.flag);
        if self.flag == 1 {
            self.items.write(sink, version);
        }
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        WolfError::require(
            self.flag == 1 || self.items.0.is_empty(),
            "save part 7: items need a `flag` of 1",
        )?;
        self.items.validate(version)
    }
}
