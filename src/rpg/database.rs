//! Read a database's values and field names together.
//!
//! Decode the `.dat` first to get the key for its `.project`, then pass both cursors to
//! [`Database::parse`]. After editing, use [`Database::dump_dat`] and
//! [`Database::dump_project`] for the two halves.
//!
//! ```no_run
//! use fenriir::rpg::{coder::{Decoded, FileType}, database::Database};
//!
//! let values = std::fs::read("DataBase.dat")?;
//! let schema = std::fs::read("DataBase.project")?;
//! let dat = Decoded::load(&values, FileType::DataBase, None)?;
//! let project = Decoded::load(&schema, FileType::Project, dat.proj_key())?;
//! let db = Database::parse(&mut dat.cursor(), &mut project.cursor(), dat.was_encrypted())?;
//! println!("{} database types", db.types.len());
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

/// The `.dat` file's magic. Byte 5 becomes `0x55` when its text is UTF-8.
///
/// `.project` files have no magic at all - they start straight in on the type count.
pub const MAGIC: Magic = Magic {
    bytes: &[0x57, 0x00, 0x00, 0x4F, 0x4C, 0x00, 0x46, 0x4D, 0x00],
    utf8_index: 5,
};

/// The four bytes separating one type's block from the next in the `.dat`.
const TYPE_SEPARATOR: [u8; 4] = [0xFE, 0xFF, 0xFF, 0xFF];

/// When a type's first unknown field is at or above this, a string follows it - some kind of
/// linked-type reference, going by content: one real game's `目的地マスタ` (Destination Master)
/// type carries `110000` here with the string `マップ設定` (Map Settings), the name of another
/// type in the same database. UberWolf's own port instead checks equality against `0x0001_D4C0`
/// (120000) - the one value it had ever seen - which mis-parses this real one: reading no string
/// desyncs every field/row count after it, eventually overrunning the buffer. `100_000` was
/// chosen as a round threshold clear of both the `110000`/`120000` positives and every ordinary
/// `unknown1` seen elsewhere (0, 1, 2, and one `10000` on a type that does *not* carry a string).
const STRING_INDICATOR_THRESHOLD: u32 = 100_000;

/// How many fields a type may declare beyond the ones it has. Both declared counts drive write
/// loops, so an edited model must not set them freely; Wolf's own files declare about 100.
const MAX_DECLARED_FIELDS: usize = 0x400;
const DECLARED_TOO_MANY: &str = "database type: `fields_size` or `field_type_list_size` is far past the type's fields";

/// Index info at or above this means the field holds a string.
const STRING_START: u32 = 0x07D0;
/// Index info at or above this means the field holds an integer.
const INT_START: u32 = 0x03E8;

/// Where a field's value lives in its row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum Slot {
    /// An integer at this position in the row's integer list.
    Int(usize),
    /// A string at this position in the row's string list.
    Str(usize),
    /// The field is disabled and holds nothing.
    ///
    /// It still counts as an integer when working out how many values a row has, which is a
    /// quirk of Wolf's own reader rather than a choice made here.
    Unused,
}

/// One column of a database type.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Field<'a> {
    /// The column's name, from the `.project`.
    pub name: Bytes<'a>,
    /// The column's type byte.
    pub kind: u8,
    /// Unknown per-field string.
    pub unknown1: Bytes<'a>,
    /// Unknown per-field string arguments.
    pub string_args: Vec<Bytes<'a>>,
    /// Unknown per-field integer arguments.
    pub args: Vec<u32>,
    /// The column's default value.
    pub default_value: u32,
    /// Where this column's value sits in a row, from the `.dat`.
    pub index_info: u32,
}

impl Field<'_> {
    /// Where this field's value lives in a row.
    #[must_use]
    pub const fn slot(&self) -> Slot {
        if self.index_info >= STRING_START {
            Slot::Str((self.index_info - STRING_START) as usize)
        } else if self.index_info >= INT_START {
            Slot::Int((self.index_info - INT_START) as usize)
        } else {
            Slot::Unused
        }
    }

    /// Whether this field's value is a string.
    #[must_use]
    pub const fn is_string(&self) -> bool {
        self.index_info >= STRING_START
    }
}

/// One row of a database type.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Row<'a> {
    /// The row's name, from the `.project`.
    pub name: Bytes<'a>,
    /// Its integer values, in field order.
    pub int_values: Vec<u32>,
    /// Its string values, in field order.
    pub string_values: Vec<Bytes<'a>>,
}

impl<'a> Row<'a> {
    /// The value of `field` in this row, if the field has one.
    #[must_use]
    pub fn get(&self, field: &Field<'_>) -> Option<Value<'a>> {
        match field.slot() {
            Slot::Int(at) => self.int_values.get(at).copied().map(Value::Int),
            Slot::Str(at) => self.string_values.get(at).cloned().map(Value::Str),
            Slot::Unused => None,
        }
    }
}

/// A single database cell.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum Value<'a> {
    /// A number.
    Int(u32),
    /// Raw text bytes - see [`Cursor::read_str`](crate::rpg::coder::Cursor::read_str).
    Str(Bytes<'a>),
}

/// One database type: a table, its columns and its rows.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Type<'a> {
    /// The type's name.
    pub name: Bytes<'a>,
    /// Its description.
    pub description: Bytes<'a>,

    /// Its columns.
    pub fields: Vec<Field<'a>>,
    /// Its rows.
    pub rows: Vec<Row<'a>>,
    /// Row names the `.project` lists beyond the rows the `.dat` holds. The original reader drops
    /// them; they are kept so the `.project` writes back whole.
    pub trailing_row_names: Vec<Bytes<'a>>,
    /// The declared field-type list length, which can exceed the field count.
    pub field_type_list_size: u32,
    /// Unknown leading value from the `.dat` block.
    pub unknown1: u32,
    /// Present only when `unknown1` is the string indicator.
    pub unknown2: Option<Bytes<'a>>,
    /// How many fields the `.dat` block described, which can be fewer than `fields` holds.
    pub fields_size: u32,
    /// The index info of described fields the `.project` has no column for, when `fields_size`
    /// is more than `fields` holds. Nothing reads them; they are kept so the `.dat` writes back whole.
    #[cfg_attr(feature = "serde", serde(default))]
    pub extra_index_info: Vec<u32>,
}

impl<'a> Type<'a> {
    /// Strip the Wolf 3.5 Pro protection layer from this type's description.
    ///
    /// Pro salts the description with ASCII control characters, which come back out only when the
    /// file is re-written - so this is the half of unprotecting that needs a writer. Line breaks
    /// are kept; everything else below `0x20` goes. UberWolf's `FixPro35Description`.
    pub fn fix_pro35_description(&mut self) {
        self.description = self.description.without_pro35_salt();
    }
    /// Read one type's schema out of the `.project` file.
    fn parse_project(cursor: &mut Cursor<'a>) -> Result<Self, WolfError> {
        let name = cursor.read_str()?.into();

        let field_count = cursor.u32()? as usize;
        let field_names = (0..field_count)
            .map(|_| cursor.read_str().map(Bytes::from))
            .collect::<Result<Vec<_>, _>>()?;

        let row_count = cursor.u32()? as usize;
        let row_names = (0..row_count)
            .map(|_| cursor.read_str().map(Bytes::from))
            .collect::<Result<Vec<_>, _>>()?;

        let description = cursor.read_str()?.into();

        let mut fields: Vec<Field<'a>> = field_names
            .into_iter()
            .map(|name| Field {
                name,
                kind: 0,
                unknown1: Bytes::default(),
                string_args: Vec::new(),
                args: Vec::new(),
                default_value: 0,
                index_info: 0,
            })
            .collect();

        // One type byte per field, then padding out to a length the file declares separately.
        let offset = cursor.offset() as u32;
        let field_type_list_size = cursor.u32()?;
        // Held to what `validate` allows, so that whatever reads also writes back from its JSON.
        if (field_type_list_size as usize) < fields.len()
            || field_type_list_size as usize > fields.len().max(MAX_DECLARED_FIELDS)
        {
            return Err(WolfError::Malformed {
                what: DECLARED_TOO_MANY,
                offset,
            });
        }
        for field in &mut fields {
            field.kind = cursor.u8()?;
        }
        cursor.skip(field_type_list_size as usize - fields.len())?;

        // Four independently-counted lists, each shorter than or equal to the field count.
        let count = cursor.u32()? as usize;
        for i in 0..count {
            let value = cursor.read_str()?;
            if let Some(field) = fields.get_mut(i) {
                field.unknown1 = value.into();
            }
        }

        let count = cursor.u32()? as usize;
        for i in 0..count {
            let value = cursor.read_string_array()?;
            if let Some(field) = fields.get_mut(i) {
                field.string_args = value.into_iter().map(Bytes::from).collect();
            }
        }

        let count = cursor.u32()? as usize;
        for i in 0..count {
            let value = cursor.read_int_array()?;
            if let Some(field) = fields.get_mut(i) {
                field.args = value;
            }
        }

        let count = cursor.u32()? as usize;
        for i in 0..count {
            let value = cursor.u32()?;
            if let Some(field) = fields.get_mut(i) {
                field.default_value = value;
            }
        }

        let rows = row_names
            .into_iter()
            .map(|name| Row {
                name,
                int_values: Vec::new(),
                string_values: Vec::new(),
            })
            .collect();

        Ok(Self {
            name,
            description,
            fields,
            rows,
            trailing_row_names: Vec::new(),
            field_type_list_size,
            unknown1: 0,
            unknown2: None,
            fields_size: 0,
            extra_index_info: Vec::new(),
        })
    }

    /// How many integers and how many strings each of this type's rows holds in the `.dat`.
    fn value_counts(&self) -> (usize, usize) {
        let described = self.fields.get(..self.fields_size as usize).unwrap_or(&self.fields);
        let strings = described.iter().filter(|f| f.is_string()).count();
        (described.len() - strings, strings)
    }

    fn validate(&self) -> Result<(), WolfError> {
        WolfError::require(
            self.unknown2.is_some() == (self.unknown1 >= STRING_INDICATOR_THRESHOLD),
            "database type: `unknown2` goes with `unknown1` of 100000 or more, and only with it",
        )?;
        let limit = self.fields.len().max(MAX_DECLARED_FIELDS);
        WolfError::require(
            self.fields_size as usize <= limit
                && (self.field_type_list_size as usize) >= self.fields.len()
                && self.field_type_list_size as usize <= limit,
            DECLARED_TOO_MANY,
        )?;
        WolfError::require(
            self.extra_index_info.len() == (self.fields_size as usize).saturating_sub(self.fields.len()),
            "database type: `extra_index_info` does not cover the described fields past the type's own",
        )?;
        let (ints, strings) = self.value_counts();
        WolfError::require(
            self.rows
                .iter()
                .all(|row| row.int_values.len() == ints && row.string_values.len() == strings),
            "database row: its values do not match the type's fields",
        )
    }

    /// Write this type's schema back into the `.project` file.
    fn dump_project(&self, sink: &mut Sink) {
        sink.write_str(&self.name);

        sink.u32(self.fields.len() as u32);
        for field in &self.fields {
            sink.write_str(&field.name);
        }

        sink.u32((self.rows.len() + self.trailing_row_names.len()) as u32);
        for row in &self.rows {
            sink.write_str(&row.name);
        }
        for name in &self.trailing_row_names {
            sink.write_str(name);
        }

        sink.write_str(&self.description);

        // One type byte per field, then padding out to the length the file declares. What the
        // padding held is not kept - the reader skips it - so it goes back as zeros.
        sink.u32(self.field_type_list_size);
        for field in &self.fields {
            sink.u8(field.kind);
        }
        for _ in 0..(self.field_type_list_size as usize).saturating_sub(self.fields.len()) {
            sink.u8(0);
        }

        // Four independently-counted lists. Wolf writes one entry per field for each.
        sink.u32(self.fields.len() as u32);
        for field in &self.fields {
            sink.write_str(&field.unknown1);
        }

        sink.u32(self.fields.len() as u32);
        for field in &self.fields {
            sink.write_string_array(&field.string_args);
        }

        sink.u32(self.fields.len() as u32);
        for field in &self.fields {
            sink.write_int_array(&field.args);
        }

        sink.u32(self.fields.len() as u32);
        for field in &self.fields {
            sink.u32(field.default_value);
        }
    }

    /// Write this type's values back into the `.dat` file.
    fn dump_dat(&self, sink: &mut Sink) {
        sink.bytes(&TYPE_SEPARATOR);

        sink.u32(self.unknown1);
        sink.u32(self.fields_size);

        if let Some(text) = &self.unknown2 {
            sink.write_str(text);
        }

        let own = self.fields.len().min(self.fields_size as usize);
        for field in &self.fields[..own] {
            sink.u32(field.index_info);
        }
        for info in &self.extra_index_info {
            sink.u32(*info);
        }

        sink.u32(self.rows.len() as u32);
        for row in &self.rows {
            for value in &row.int_values {
                sink.u32(*value);
            }
            for value in &row.string_values {
                sink.write_str(value);
            }
        }
    }

    /// Fill in this type's values from the `.dat` file.
    fn parse_dat(&mut self, cursor: &mut Cursor<'a>) -> Result<(), WolfError> {
        cursor.expect(&TYPE_SEPARATOR, "database type separator")?;

        self.unknown1 = cursor.u32()?;
        let offset = cursor.offset() as u32;
        self.fields_size = cursor.u32()?;
        if self.fields_size as usize > self.fields.len().max(MAX_DECLARED_FIELDS) {
            return Err(WolfError::Malformed {
                what: DECLARED_TOO_MANY,
                offset,
            });
        }

        if self.unknown1 >= STRING_INDICATOR_THRESHOLD {
            self.unknown2 = Some(cursor.read_str()?.into());
        }

        for i in 0..self.fields_size as usize {
            let index_info = cursor.u32()?;
            match self.fields.get_mut(i) {
                Some(field) => field.index_info = index_info,
                None => self.extra_index_info.push(index_info),
            }
        }

        // A row count below what the .project listed truncates the rows; one above it has no names.
        let offset = cursor.offset() as u32;
        let row_count = cursor.u32()? as usize;
        if row_count > self.rows.len() {
            return Err(WolfError::Malformed {
                what: "database .dat row count exceeds .project row count",
                offset,
            });
        }
        if self.rows.len() > row_count {
            self.trailing_row_names = self.rows.drain(row_count..).map(|row| row.name).collect();
        }

        // Every row holds the same shape: all its integers, then all its strings. A field whose
        // index info is below INT_START is disabled, and still counts toward the integers.
        let (int_count, str_count) = self.value_counts();

        for row in &mut self.rows {
            row.int_values = (0..int_count).map(|_| cursor.u32()).collect::<Result<_, _>>()?;
            row.string_values = (0..str_count)
                .map(|_| cursor.read_str().map(Bytes::from))
                .collect::<Result<_, _>>()?;
        }

        Ok(())
    }
}

/// A parsed database.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Database<'a> {
    /// Whether the `.dat`'s text is UTF-8 rather than Shift-JIS, as its magic declared.
    pub is_utf8: bool,
    /// The format version, which is also repeated as the `.dat`'s final byte.
    pub version: u8,
    /// The types the database holds.
    pub types: Vec<Type<'a>>,
}

impl<'a> Database<'a> {
    /// Strip the Wolf 3.5 Pro protection layer from every type's description.
    ///
    /// The result only reaches disk once the database is dumped again; see
    /// [`Type::fix_pro35_description`].
    pub fn fix_pro35_descriptions(&mut self) {
        for ty in &mut self.types {
            ty.fix_pro35_description();
        }
    }
    /// Parse a database from its two decoded halves.
    ///
    /// `dat` must be a decoded `.dat`; `project` its paired `.project`, decoded with the key the
    /// `.dat` yielded. `was_encrypted` says whether the `.dat`'s decryption consumed its magic,
    /// which is [`Decoded::was_encrypted`](crate::rpg::coder::Decoded::was_encrypted).
    ///
    /// # Errors
    ///
    /// [`WolfError::BadMagic`], [`WolfError::Truncated`], [`WolfError::Malformed`] when the two
    /// halves disagree on the type count or the trailing version byte does not match, and
    /// [`WolfError::TrailingBytes`] if either file has anything left over.
    pub fn parse(dat: &mut Cursor<'a>, project: &mut Cursor<'a>, was_encrypted: bool) -> Result<Self, WolfError> {
        // Decryption strips the magic off, so it is only there to verify when nothing decrypted.
        if !was_encrypted {
            dat.verify_magic(&MAGIC)?;
        }
        let is_utf8 = dat.is_utf8();
        let version = dat.u8()?;

        // The .project has no magic and no version - it opens on the type count.
        let project_count = project.u32()? as usize;
        let mut types = (0..project_count)
            .map(|_| Type::parse_project(project))
            .collect::<Result<Vec<_>, _>>()?;

        if !project.is_empty() {
            return Err(WolfError::TrailingBytes {
                remaining: project.remaining() as u32,
            });
        }

        let offset = dat.offset() as u32;
        let dat_count = dat.u32()? as usize;
        if dat_count != types.len() {
            return Err(WolfError::Malformed {
                what: "database type count disagrees between .dat and .project",
                offset,
            });
        }

        for ty in &mut types {
            ty.parse_dat(dat)?;
        }

        let offset = dat.offset() as u32;
        if dat.u8()? != version {
            return Err(WolfError::Malformed {
                what: "database trailing version byte",
                offset,
            });
        }

        if !dat.is_empty() {
            return Err(WolfError::TrailingBytes {
                remaining: dat.remaining() as u32,
            });
        }

        Ok(Self {
            is_utf8,
            version,
            types,
        })
    }

    /// Check that [`Database::dump_dat`] and [`Database::dump_project`] can write this database so
    /// that it reads back as it is. Worth calling on anything edited: they write whatever they are
    /// given.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first thing that does not fit the format.
    pub fn validate(&self) -> Result<(), WolfError> {
        self.types.iter().try_for_each(Type::validate)
    }

    /// Write the `.dat` half back out, as the decoded binary bytes - the same wire format
    /// [`Decoded::load`](crate::rpg::coder::Decoded::load) undid, not text of any kind.
    ///
    /// `was_encrypted` must match what [`Database::parse`] was given: when decryption consumed
    /// the magic, it is not written back either, so the result lines up with what was parsed.
    #[must_use]
    pub fn dump_dat(&self, was_encrypted: bool) -> Vec<u8> {
        let mut sink = Sink::with_capacity(64 * 1024, self.is_utf8);

        if !was_encrypted {
            sink.write_magic(&MAGIC);
        }
        sink.u8(self.version);

        sink.u32(self.types.len() as u32);
        for ty in &self.types {
            ty.dump_dat(&mut sink);
        }

        sink.u8(self.version);
        sink.into_vec()
    }

    /// Write the `.project` half back out, as the decoded binary bytes.
    ///
    /// The XOR obfuscation a Pro `.project` carries is not re-applied.
    #[must_use]
    pub fn dump_project(&self) -> Vec<u8> {
        let mut sink = Sink::with_capacity(16 * 1024, self.is_utf8);

        sink.u32(self.types.len() as u32);
        for ty in &self.types {
            ty.dump_project(&mut sink);
        }

        sink.into_vec()
    }
}
