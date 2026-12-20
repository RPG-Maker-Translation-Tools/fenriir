//! Read a save's variable database. [`VariableType::values`] yields field indices
//! and values for one row. Look up field names in the game's `CDataBase.project`.
//!
//! ```no_run
//! use fenriir::rpg::save::Save;
//!
//! let bytes = std::fs::read("Save/Save01.sav")?;
//! let save = Save::parse(&bytes)?;
//! for group in &save.variables.types.0 {
//!     for (field, value) in group.values(0) {
//!         println!("Type {}, field {field}: {value:?}", group.data_id);
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::wire::{List32, Text32, Wire};
use crate::{
    error::WolfError,
    rpg::coder::{Cursor, Sink},
};
use alloc::vec::Vec;

/// A field kind of `2000` or more is a string; anything below is a number.
const FIRST_STRING_KIND: u32 = 2000;

/// The most rows all the types with no fields can claim between them, since those take no bytes to
/// read.
const MAX_EMPTY_ROWS: u32 = 0x10000;

/// One row of a type: its numbers, then its strings, each in field order.
///
/// The format stores all of a row's numbers first and all its strings after, whatever order the
/// fields are in; these two lists are in field order within their kind, so the `n`-th number is
/// the `n`-th field whose kind is below 2000.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Row {
    /// The number fields.
    pub numbers: Vec<i32>,
    /// The string fields.
    pub strings: Vec<Text32>,
}

impl Row {
    fn read(cursor: &mut Cursor<'_>, version: u16, kinds: &[u32]) -> Result<Self, WolfError> {
        let mut numbers = Vec::new();
        let mut strings = Vec::new();
        for _ in kinds.iter().filter(|kind| **kind < FIRST_STRING_KIND) {
            numbers.push(i32::read(cursor, version)?);
        }
        for _ in kinds.iter().filter(|kind| **kind >= FIRST_STRING_KIND) {
            strings.push(Text32::read(cursor, version)?);
        }
        Ok(Self { numbers, strings })
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        self.numbers.iter().for_each(|number| number.write(sink, version));
        self.strings.iter().for_each(|string| string.write(sink, version));
    }
}

/// A type: how its fields are laid out, and its rows.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct VariableType {
    /// How the field count is written. Below zero it is a flag and the count follows; zero or
    /// more *is* the count, and is rewritten as `kinds.len()`.
    pub marker: i32,
    /// Set when `marker` is `-2` or less, and says which rows the names come from.
    pub data_id: i32,
    /// One entry per field: below 2000 a number, from 2000 a string.
    pub kinds: Vec<u32>,
    /// The rows. Each must hold as many numbers and strings as `kinds` has of each.
    pub rows: Vec<Row>,
}

/// One value of a row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value<'a> {
    /// A number field.
    Number(i32),
    /// A string field.
    Text(&'a Text32),
}

impl VariableType {
    /// The values of row `row`, each with the index of the field it belongs to - the index to look
    /// the name up under in the matching type of `CDataBase.project`. Empty for a row that is not
    /// there.
    pub fn values(&self, row: usize) -> impl Iterator<Item = (usize, Value<'_>)> + '_ {
        let row = self.rows.get(row);
        let (mut next_number, mut next_text) = (0, 0);
        self.kinds.iter().enumerate().filter_map(move |(field, kind)| {
            let row = row?;
            if *kind < FIRST_STRING_KIND {
                next_number += 1;
                Some((field, Value::Number(*row.numbers.get(next_number - 1)?)))
            } else {
                next_text += 1;
                Some((field, Value::Text(row.strings.get(next_text - 1)?)))
            }
        })
    }
}

impl Wire for VariableType {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let marker = i32::read(cursor, version)?;
        let mut data_id = 0;
        let count = if marker <= -1 {
            if marker <= -2 {
                data_id = i32::read(cursor, version)?;
            }
            cursor.u32()?
        } else {
            marker as u32
        };

        if count as usize > cursor.remaining() {
            return Err(WolfError::Truncated { what: "field kinds" });
        }
        let kinds = (0..count).map(|_| cursor.u32()).collect::<Result<Vec<_>, _>>()?;

        let row_count = cursor.u32()?;
        if kinds.is_empty() && row_count > MAX_EMPTY_ROWS {
            return Err(WolfError::Malformed {
                what: "rows of a type with no fields",
                offset: cursor.offset() as u32,
            });
        }

        let mut rows = Vec::with_capacity(cursor.capacity_for::<Row>(row_count as usize));
        for _ in 0..row_count {
            rows.push(Row::read(cursor, version, &kinds)?);
        }
        Ok(Self {
            marker,
            data_id,
            kinds,
            rows,
        })
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        // A marker of zero or more is the field count itself, so only a negative one is written
        // as such, ahead of the count.
        if self.marker < 0 {
            sink.u32(self.marker as u32);
            if self.marker <= -2 {
                sink.u32(self.data_id as u32);
            }
        }
        sink.u32(self.kinds.len() as u32);
        self.kinds.iter().for_each(|kind| sink.u32(*kind));

        sink.u32(self.rows.len() as u32);
        self.rows.iter().for_each(|row| row.write(sink, version));
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        let numbers = self.kinds.iter().filter(|kind| **kind < FIRST_STRING_KIND).count();
        let strings = self.kinds.len() - numbers;
        WolfError::require(
            self.rows
                .iter()
                .all(|row| row.numbers.len() == numbers && row.strings.len() == strings),
            "save variables: a row's values do not match the type's `kinds`",
        )?;
        self.rows
            .iter()
            .flat_map(|row| &row.strings)
            .try_for_each(|text| text.validate(version))
    }
}

/// Every type of the variable database, in `CDataBase.project` order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct VariableDatabase {
    /// A byte the game reads and does not use.
    pub v1: u8,
    /// The types.
    pub types: List32<VariableType>,
}

impl Wire for VariableDatabase {
    fn read(cursor: &mut Cursor<'_>, version: u16) -> Result<Self, WolfError> {
        let v1 = cursor.u8()?;
        let count = cursor.u32()?;
        // The count is signed, as `List32`'s is.
        if count > i32::MAX as u32 {
            return Err(WolfError::Malformed {
                what: "negative count",
                offset: cursor.offset() as u32,
            });
        }

        let mut types = Vec::with_capacity(cursor.capacity_for::<VariableType>(count as usize));
        let mut empty_rows = 0;
        for _ in 0..count {
            let ty = VariableType::read(cursor, version)?;
            if ty.kinds.is_empty() {
                empty_rows += ty.rows.len();
                if empty_rows > MAX_EMPTY_ROWS as usize {
                    return Err(WolfError::Malformed {
                        what: "rows of types with no fields",
                        offset: cursor.offset() as u32,
                    });
                }
            }
            types.push(ty);
        }
        Ok(Self {
            v1,
            types: List32(types),
        })
    }

    fn write(&self, sink: &mut Sink, version: u16) {
        sink.u8(self.v1);
        self.types.write(sink, version);
    }

    fn validate(&self, version: u16) -> Result<(), WolfError> {
        let empty_rows: usize = self
            .types
            .0
            .iter()
            .filter(|ty| ty.kinds.is_empty())
            .map(|ty| ty.rows.len())
            .sum();
        WolfError::require(
            empty_rows <= MAX_EMPTY_ROWS as usize,
            "save variables: too many rows of types with no fields",
        )?;
        self.types.validate(version)
    }
}
