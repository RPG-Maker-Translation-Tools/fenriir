//! The on-disk structures of a DXA archive.
//!
//! Layout is header, then file data, then one contiguous block holding the name table, the file
//! table and the directory table. Every offset in the header points into that block or into the
//! data region, and nothing is streamed - which is what makes a purely in-memory reader possible.
//!
//! Three generations share that shape but not their field widths, so every structure here is
//! parsed through a [`Generation`] rather than cast from bytes:
//!
//! | Generation | Versions | Header | File entry | Directory entry | Offsets |
//! |---|---|---|---|---|---|
//! | [`Generation::V5`] | 1-5 | 28 (24 before v4) | 44 (40 before v2) | 16 | 32-bit |
//! | [`Generation::V6`] | 6 | 48 | 64 | 32 | 64-bit |
//! | [`Generation::V8`] | 7-8 | 64 | 72 | 32 | 64-bit |
//!
//! Only v8 adds a Huffman layer, per-file keys, flags, and the reserved bytes Wolf keys its
//! ciphers from.

use crate::error::DxaError;
use alloc::vec::Vec;

/// The two magic bytes every DXA archive starts with.
pub const MAGIC: [u8; 2] = *b"DX";

/// The highest version each generation reads.
pub const VERSION_V5: u16 = 5;
/// The only version [`Generation::V6`] reads.
pub const VERSION_V6: u16 = 6;
/// The only version [`Generation::V8`] reads.
pub const VERSION_V8: u16 = 8;

/// Set when file data is not XOR-obfuscated at all. v8 only.
pub const FLAG_NO_KEY: u32 = 0x1;
/// Set when the name/file/directory block is stored uncompressed. v8 only.
pub const FLAG_NO_HEAD_PRESS: u32 = 0x2;

/// `HuffmanEncodeKB` value meaning "the whole file was Huffman-coded", rather than just its ends.
pub const HUFFMAN_WHOLE_FILE: u8 = 0xFF;

/// Win32's `FILE_ATTRIBUTE_DIRECTORY`, which is how a file table entry says it is a directory.
pub const ATTRIBUTE_DIRECTORY: u64 = 0x10;

/// Which DXA format generation an archive belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Generation {
    /// DXA v1-v5: 32-bit offsets, no compression of the header block, no Huffman.
    V5,
    /// DXA v6: v5 widened to 64-bit offsets.
    V6,
    /// DXA v7-v8: adds flags, per-file keys, Huffman, and Wolf's crypt fields.
    V8,
}

impl Generation {
    /// The generation that reads `version`.
    #[must_use]
    pub const fn for_version(version: u16) -> Option<Self> {
        match version {
            1..=VERSION_V5 => Some(Self::V5),
            VERSION_V6 => Some(Self::V6),
            7 | VERSION_V8 => Some(Self::V8),
            _ => None,
        }
    }

    /// Bytes of the fixed header this generation reads.
    ///
    /// v1-v3 store only 24, but DxLib reads 28 regardless and ignores the code page it did not
    /// find - so this is 28 for the whole v5 family. Fine for reading, where every real file has
    /// plenty more data past the header anyway; [`Self::write_head_size`] is the version-exact
    /// size a v1-v3 archive actually has to be *written* with to come back byte for byte.
    #[must_use]
    pub const fn head_size(self) -> usize {
        match self {
            Self::V5 => 28,
            Self::V6 => 48,
            Self::V8 => 64,
        }
    }

    /// Bytes of the fixed header to actually write, which for V5 depends on `version`: `DARC_HEAD_VER5`
    /// grew a trailing `CodePage` field at some point, so v1-v3 archives are 24 bytes and v4-v5 are
    /// the full 28. Every real v1-v3 archive checked has `DataStartAddress == 24`, confirming this -
    /// writing the tolerant, read-side 28 for one desyncs `data_start` (and everything after it) by
    /// exactly the 4 bytes DxLib's own encoder never wrote.
    #[must_use]
    pub const fn write_head_size(self, version: u16) -> usize {
        match self {
            Self::V5 if version <= 3 => 24,
            _ => self.head_size(),
        }
    }

    /// Bytes of the keystream this generation's XOR uses.
    #[must_use]
    pub const fn key_bytes(self) -> usize {
        match self {
            Self::V5 | Self::V6 => super::key::KEY_BYTES_V5,
            Self::V8 => super::key::KEY_BYTES_V8,
        }
    }

    /// Whether offsets are 64-bit. They are 32-bit only in the v5 family.
    #[must_use]
    pub const fn is_wide(self) -> bool {
        !matches!(self, Self::V5)
    }

    /// The value that stands for "absent" in this generation's offset fields.
    #[must_use]
    pub const fn none(self) -> u64 {
        if self.is_wide() { u64::MAX } else { u32::MAX as u64 }
    }

    /// Bytes of one directory table entry.
    #[must_use]
    pub const fn directory_size(self) -> usize {
        if self.is_wide() { 32 } else { 16 }
    }

    /// Bytes of one file table entry, which the v5 family also varies by version.
    #[must_use]
    pub const fn file_head_size(self, version: u16) -> usize {
        match self {
            // v1 has no PressDataSize.
            Self::V5 if version < 2 => 40,
            Self::V5 => 44,
            Self::V6 => 64,
            Self::V8 => 72,
        }
    }
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, DxaError> {
    data.get(at..)
        .and_then(|rest| rest.get(..2))
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(DxaError::Truncated { what: "archive header" })
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, DxaError> {
    data.get(at..)
        .and_then(|rest| rest.get(..4))
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(DxaError::Truncated { what: "archive header" })
}

fn u64_at(data: &[u8], at: usize) -> Result<u64, DxaError> {
    data.get(at..)
        .and_then(|rest| rest.get(..8))
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
        .ok_or(DxaError::Truncated { what: "archive header" })
}

/// Read an offset field, which is 32 bits wide before v6.
fn offset_at(data: &[u8], at: usize, generation: Generation) -> Result<u64, DxaError> {
    if generation.is_wide() {
        u64_at(data, at)
    } else {
        u32_at(data, at).map(u64::from)
    }
}

/// An archive header.
///
/// Fields absent from a generation take neutral values: pre-v8 archives have no flags, no
/// Huffman split and no reserved bytes, so those read as zero.
///
/// Two v8 fields are Wolf's, not DxLib's: the high half of [`Head::flags`] carries Wolf's crypt
/// version, and [`Head::reserve`] is the per-archive password its ciphers are keyed from. Stock
/// DxLib leaves both zero.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    /// Format version.
    pub version: u16,
    /// Which generation reads this archive.
    pub generation: Generation,
    /// Size of the name/file/directory block once decompressed.
    pub head_size: u64,
    /// Absolute offset of the first file's data.
    pub data_start: u64,
    /// Absolute offset of the name table, which is also where the header block begins.
    pub name_table_start: u64,
    /// Offset of the file table, relative to [`Head::name_table_start`].
    pub file_table_start: u64,
    /// Offset of the directory table, relative to [`Head::name_table_start`]. The root directory
    /// sits at offset 0 within it.
    pub dir_table_start: u64,
    /// Code page filenames are stored in - 932 (Shift-JIS) for Japanese games. Zero before v4,
    /// which stored no code page at all.
    pub char_code_format: u32,
    /// v8 only. Low half is [`FLAG_NO_KEY`] / [`FLAG_NO_HEAD_PRESS`]; high half is Wolf's crypt
    /// version.
    pub flags: u32,
    /// v8 only. How many KiB at each end of a file were Huffman-coded, or
    /// [`HUFFMAN_WHOLE_FILE`].
    pub huffman_encode_kb: u8,
    /// v8 only. DxLib's reserved bytes, which Wolf repurposes as its cipher password.
    pub reserve: [u8; 15],
}

impl Head {
    /// Parse a header that has already been de-obfuscated, if its generation obfuscates it.
    ///
    /// v8 stores its header in the clear; v1-v6 XOR theirs with the archive key at position 0,
    /// so the caller has to undo that before this can read anything.
    ///
    /// # Errors
    ///
    /// [`DxaError::BadMagic`] if the data does not start with `DX`,
    /// [`DxaError::UnsupportedVersion`] for a version no generation reads, and
    /// [`DxaError::Truncated`] if the buffer is shorter than a header.
    pub fn parse(data: &[u8]) -> Result<Self, DxaError> {
        if data.len() < 4 {
            return Err(DxaError::Truncated { what: "archive header" });
        }
        if data[..2] != MAGIC {
            return Err(DxaError::BadMagic);
        }

        let version = u16_at(data, 2)?;
        let generation = Generation::for_version(version).ok_or(DxaError::UnsupportedVersion { version })?;

        if data.len() < generation.head_size() {
            return Err(DxaError::Truncated { what: "archive header" });
        }

        // Offsets sit at different places once the fields ahead of them widen.
        let (data_start, name_table, file_table, dir_table) = match generation {
            Generation::V5 => (8, 12, 16, 20),
            _ => (8, 16, 24, 32),
        };

        let mut head = Self {
            version,
            generation,
            head_size: u64::from(u32_at(data, 4)?),
            data_start: offset_at(data, data_start, generation)?,
            name_table_start: offset_at(data, name_table, generation)?,
            file_table_start: offset_at(data, file_table, generation)?,
            dir_table_start: offset_at(data, dir_table, generation)?,
            char_code_format: 0,
            flags: 0,
            huffman_encode_kb: HUFFMAN_WHOLE_FILE,
            reserve: [0; 15],
        };

        match generation {
            // The code page arrived in v4; before that these bytes belong to whatever follows.
            Generation::V5 if version >= 4 => head.char_code_format = u32_at(data, 24)?,
            Generation::V5 => {}
            Generation::V6 => head.char_code_format = u64_at(data, 40)? as u32,
            Generation::V8 => {
                head.char_code_format = u32_at(data, 40)?;
                head.flags = u32_at(data, 44)?;
                head.huffman_encode_kb = data[48];
                head.reserve.copy_from_slice(&data[49..64]);
            }
        }

        Ok(head)
    }

    /// Wolf's crypt version, from the high half of [`Head::flags`].
    ///
    /// `0` for stock DxLib, for every pre-v8 archive, and for Wolf 2.x, none of which carry one.
    #[must_use]
    pub const fn crypt_version(&self) -> u16 {
        (self.flags >> 16) as u16
    }

    /// Whether file data is stored without the XOR layer.
    #[must_use]
    pub const fn no_key(&self) -> bool {
        self.flags & FLAG_NO_KEY != 0
    }

    /// Whether the name/file/directory block is stored uncompressed.
    ///
    /// Always true before v7: those generations never compressed it.
    #[must_use]
    pub const fn no_head_press(&self) -> bool {
        !matches!(self.generation, Generation::V8) || self.flags & FLAG_NO_HEAD_PRESS != 0
    }

    /// Whether file data is XORed at its own file offset rather than at a size-derived position.
    ///
    /// True only for v1-v4. v5 changed the scheme, which is what its "encryption changed"
    /// version note refers to.
    #[must_use]
    pub const fn xors_at_file_offset(&self) -> bool {
        matches!(self.generation, Generation::V5) && self.version < 5
    }
}

/// One entry in the file table - a file or a subdirectory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileHead {
    /// Offset of this entry's name record, relative to the name table.
    pub name_address: u64,
    /// Win32 file attributes; [`ATTRIBUTE_DIRECTORY`] selects the directory interpretation.
    pub attributes: u64,
    /// For a file, the offset of its data relative to [`Head::data_start`]. For a directory, the
    /// offset of its [`Directory`] record relative to the directory table.
    pub data_address: u64,
    /// Uncompressed size. Also the XOR keystream seed for this file's data.
    pub data_size: u64,
    /// Creation, last-access and last-write times, as Win32 `FILETIME`s.
    ///
    /// Nothing here reads them, but they are part of the bytes on disk, so an archive cannot be
    /// rebuilt byte-identically without carrying them through.
    pub time: [u64; 3],
    /// LZ-compressed size, or `None` when the file is not LZ-compressed.
    pub press_data_size: Option<u64>,
    /// Huffman-coded size, or `None`. v8 only.
    pub huff_press_data_size: Option<u64>,
}

impl FileHead {
    /// Parse one entry out of the file table.
    ///
    /// # Errors
    ///
    /// [`DxaError::Truncated`] if the table does not hold a whole entry at `at`.
    pub fn parse(table: &[u8], at: usize, head: &Head) -> Result<Self, DxaError> {
        let generation = head.generation;
        let size = generation.file_head_size(head.version);

        let data = table
            .get(at..)
            .and_then(|rest| rest.get(..size))
            .ok_or(DxaError::Truncated {
                what: "file table entry",
            })?;

        // Name and attributes, then three 64-bit FILETIMEs, then the data fields. Only the first
        // two fields change width between generations; the times are always 64-bit.
        let (attrs, after_time) = if generation.is_wide() { (8, 40) } else { (4, 32) };

        let absent = generation.none();
        let optional = |value: u64| if value == absent { None } else { Some(value) };

        let step = if generation.is_wide() { 8 } else { 4 };
        let press_at = after_time + step * 2;

        Ok(Self {
            name_address: offset_at(data, 0, generation)?,
            attributes: offset_at(data, attrs, generation)?,
            data_address: offset_at(data, after_time, generation)?,
            data_size: offset_at(data, after_time + step, generation)?,
            time: [
                u64_at(data, after_time - 24)?,
                u64_at(data, after_time - 16)?,
                u64_at(data, after_time - 8)?,
            ],
            // v1 stored no compressed size at all.
            press_data_size: if size > press_at {
                optional(offset_at(data, press_at, generation)?)
            } else {
                None
            },
            huff_press_data_size: if matches!(generation, Generation::V8) {
                optional(u64_at(data, press_at + 8)?)
            } else {
                None
            },
        })
    }

    /// Whether this entry is a subdirectory rather than a file.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        self.attributes & ATTRIBUTE_DIRECTORY != 0
    }
}

/// One entry in the directory table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Directory {
    /// Offset of this directory's own [`FileHead`], relative to the file table.
    pub directory_address: u64,
    /// Offset of the parent's [`Directory`] record, or the generation's "absent" value for the
    /// root.
    pub parent_directory_address: u64,
    /// How many entries this directory holds.
    pub file_head_num: u64,
    /// Offset of the first of them, relative to the file table.
    pub file_head_address: u64,
    /// The value [`Directory::parent_directory_address`] takes at the root.
    absent: u64,
}

impl Directory {
    /// Build one for writing, given the generation whose "absent" value marks the root.
    #[must_use]
    pub const fn new(
        generation: Generation,
        directory_address: u64,
        parent_directory_address: u64,
        file_head_num: u64,
        file_head_address: u64,
    ) -> Self {
        Self {
            directory_address,
            parent_directory_address,
            file_head_num,
            file_head_address,
            absent: generation.none(),
        }
    }

    /// Parse one entry out of the directory table.
    ///
    /// # Errors
    ///
    /// [`DxaError::Truncated`] if the table does not hold a whole entry at `at`.
    pub fn parse(table: &[u8], at: usize, generation: Generation) -> Result<Self, DxaError> {
        let data = table
            .get(at..)
            .and_then(|rest| rest.get(..generation.directory_size()))
            .ok_or(DxaError::Truncated {
                what: "directory table entry",
            })?;

        let step = if generation.is_wide() { 8 } else { 4 };

        Ok(Self {
            directory_address: offset_at(data, 0, generation)?,
            parent_directory_address: offset_at(data, step, generation)?,
            file_head_num: offset_at(data, step * 2, generation)?,
            file_head_address: offset_at(data, step * 3, generation)?,
            absent: generation.none(),
        })
    }

    /// Whether this is the archive's root directory.
    #[must_use]
    pub const fn is_root(&self) -> bool {
        self.parent_directory_address == self.absent
    }
}

/// A filename record in the name table.
///
/// Each record stores the name twice - uppercased first, then as it was - so that lookups can be
/// case-insensitive without transforming anything at read time. Both copies are padded to a
/// multiple of four bytes. The layout is the same in every generation.
///
/// ```text
/// u16 pack_num   // (len + 1 + 3) / 4
/// u16 parity     // sum of the uppercased bytes
/// u8  upper[pack_num * 4]
/// u8  original[pack_num * 4]
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Name<'a> {
    /// The name as it was stored, NUL padding trimmed. Raw bytes in the archive's code page.
    pub original: &'a [u8],
    /// The uppercased copy, NUL padding trimmed. This is what v8's per-file keys are built from.
    pub upper: &'a [u8],
}

impl<'a> Name<'a> {
    /// Read the record at `at` in the name table.
    ///
    /// # Errors
    ///
    /// [`DxaError::Truncated`] if the record runs past the end of the table.
    pub fn parse(table: &'a [u8], at: usize) -> Result<Self, DxaError> {
        let pack_num = u16_at(table, at)? as usize;
        let span = pack_num * 4;

        let upper = table
            .get(at + 4..at + 4 + span)
            .ok_or(DxaError::Truncated { what: "name table" })?;
        let original = table
            .get(at + 4 + span..at + 4 + span * 2)
            .ok_or(DxaError::Truncated { what: "name table" })?;

        Ok(Self {
            original: trim_nul(original),
            upper: trim_nul(upper),
        })
    }
}

fn trim_nul(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|b| *b == 0) {
        Some(at) => &bytes[..at],
        None => bytes,
    }
}

// ---------------------------------------------------------------- writing
//
// The mirror of the `parse` methods above, laying the same fields back out at the same offsets.
// Everything is little-endian, and every field that widened between generations is written at the
// width its generation uses.

/// Append `value` at this generation's offset width.
fn put_offset(out: &mut Vec<u8>, generation: Generation, value: u64) {
    if generation.is_wide() {
        out.extend_from_slice(&value.to_le_bytes());
    } else {
        out.extend_from_slice(&(value as u32).to_le_bytes());
    }
}

impl Head {
    /// Write the fixed archive header - 28, 48 or 64 bytes, depending on the generation.
    ///
    /// The three table offsets and the data start are the caller's to have computed; nothing is
    /// derived here.
    #[must_use]
    pub fn write(&self) -> Vec<u8> {
        let generation = self.generation;
        let mut out = Vec::with_capacity(generation.head_size());

        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&(self.head_size as u32).to_le_bytes());

        put_offset(&mut out, generation, self.data_start);
        put_offset(&mut out, generation, self.name_table_start);
        put_offset(&mut out, generation, self.file_table_start);
        put_offset(&mut out, generation, self.dir_table_start);

        match generation {
            Generation::V5 => {
                if self.version >= 4 {
                    out.extend_from_slice(&self.char_code_format.to_le_bytes());
                }
            }
            Generation::V6 => out.extend_from_slice(&u64::from(self.char_code_format).to_le_bytes()),
            Generation::V8 => {
                out.extend_from_slice(&self.char_code_format.to_le_bytes());
                out.extend_from_slice(&self.flags.to_le_bytes());
                out.push(self.huffman_encode_kb);
                out.extend_from_slice(&self.reserve);
            }
        }

        out.resize(generation.write_head_size(self.version), 0);
        out
    }
}

impl FileHead {
    /// Write one file-table entry, at this generation's entry size.
    #[must_use]
    pub fn write(&self, generation: Generation, version: u16) -> Vec<u8> {
        let size = generation.file_head_size(version);
        let mut out = Vec::with_capacity(size);
        let absent = generation.none();

        put_offset(&mut out, generation, self.name_address);
        put_offset(&mut out, generation, self.attributes);
        for time in self.time {
            out.extend_from_slice(&time.to_le_bytes());
        }
        put_offset(&mut out, generation, self.data_address);
        put_offset(&mut out, generation, self.data_size);

        if out.len() < size {
            put_offset(&mut out, generation, self.press_data_size.unwrap_or(absent));
        }
        if matches!(generation, Generation::V8) && out.len() < size {
            out.extend_from_slice(&self.huff_press_data_size.unwrap_or(absent).to_le_bytes());
        }

        out.resize(size, 0);
        out
    }
}

impl Directory {
    /// Write one directory-table entry.
    #[must_use]
    pub fn write(&self, generation: Generation) -> Vec<u8> {
        let mut out = Vec::with_capacity(generation.directory_size());

        put_offset(&mut out, generation, self.directory_address);
        put_offset(&mut out, generation, self.parent_directory_address);
        put_offset(&mut out, generation, self.file_head_num);
        put_offset(&mut out, generation, self.file_head_address);

        out.resize(generation.directory_size(), 0);
        out
    }
}

/// Uppercase a filename the way DxLib does: ASCII letters only, and never inside a multi-byte
/// Shift-JIS character.
///
/// A CP932 lead byte is `0x81..=0x9F` or `0xE0..=0xFC`; the byte after one is a trail byte and is
/// copied through untouched, which is what keeps a two-byte kana from being mangled into a
/// different character.
#[must_use]
pub fn uppercase_name(name: &[u8]) -> Vec<u8> {
    uppercased(name).collect()
}

/// [`uppercase_name`], one byte at a time.
pub(crate) fn uppercased(name: &[u8]) -> impl ExactSizeIterator<Item = u8> + '_ {
    let mut trail = false;
    name.iter().enumerate().map(move |(at, &byte)| {
        if trail {
            trail = false;
            byte
        } else if matches!(byte, 0x81..=0x9F | 0xE0..=0xFC) && at + 1 < name.len() {
            trail = true;
            byte
        } else {
            byte.to_ascii_uppercase()
        }
    })
}

/// How many bytes the character at the front of `rest` takes in `code_page`: 2 for a lead byte of
/// a double-byte code page followed by a trail byte, 1 for anything else.
///
/// Archives from before v4 declare no code page (0) and are Shift-JIS.
pub(crate) fn char_len(rest: &[u8], code_page: u32) -> usize {
    let lead = rest.first().is_some_and(|&byte| match code_page {
        0 | 932 => matches!(byte, 0x81..=0x9F | 0xE0..=0xFC),
        936 | 949 | 950 => matches!(byte, 0x81..=0xFE),
        _ => false,
    });

    // No trail byte is below `0x40`, so a `/` is never swallowed.
    if lead && rest.get(1).is_some_and(|&trail| trail >= 0x40) {
        2
    } else {
        1
    }
}

/// Split a path at `/` and `\`, dropping empty parts.
///
/// The second byte of a Shift-JIS character such as `表` is `\`, so a path that is not UTF-8 is
/// read in `code_page`, and the second byte of a character is never a separator.
#[must_use]
pub fn split_path(path: &[u8], code_page: u32) -> Vec<&[u8]> {
    // UTF-8 never hides a separator inside a character, whatever the header claims.
    let utf8 = core::str::from_utf8(path).is_ok();
    let mut parts = Vec::new();
    let (mut start, mut at) = (0, 0);

    while at < path.len() {
        let len = if utf8 { 1 } else { char_len(&path[at..], code_page) };
        if len == 1 && matches!(path[at], b'/' | b'\\') {
            parts.push(&path[start..at]);
            start = at + 1;
        }
        at += len;
    }

    parts.push(&path[start..]);
    parts.retain(|part| !part.is_empty());
    parts
}

/// Append one name record to the name table, returning how many bytes it took.
///
/// The record is `u16 pack_num`, `u16 parity`, then the uppercased and original forms, each
/// zero-padded to `pack_num * 4`. `parity` is the byte sum of the uppercased form, which nothing
/// in this crate checks but which DxLib writes - so it has to be right for a rebuild to match.
///
/// An empty name is a bare zero `u32`, as DxLib's `AddFileNameData` special-cases it.
pub fn write_name(out: &mut Vec<u8>, original: &[u8], upper: &[u8]) -> usize {
    if original.is_empty() {
        out.extend_from_slice(&[0; 4]);
        return 4;
    }

    let pack_num = (original.len() + 1).div_ceil(4);
    let padded = pack_num * 4;

    out.extend_from_slice(&(pack_num as u16).to_le_bytes());

    let parity: u32 = upper.iter().map(|b| u32::from(*b)).sum();
    out.extend_from_slice(&(parity as u16).to_le_bytes());

    out.extend_from_slice(upper);
    out.resize(out.len() + padded - upper.len(), 0);

    out.extend_from_slice(original);
    out.resize(out.len() + padded - original.len(), 0);

    padded * 2 + 4
}
