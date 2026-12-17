//! Decrypt and decompress a project file with [`Decoded::load`].
//!
//! Choose the [`FileType`] by filename. Only a `.project` file needs the [`Decoded::proj_key`]
//! from its paired database. Use [`Decoded::bytes`] for the payload or [`Decoded::cursor`] for
//! parsing.
//!
//! ```no_run
//! use fenriir::rpg::coder::{Decoded, FileType};
//!
//! let bytes = std::fs::read("Game.dat")?;
//! let file = Decoded::load(&bytes, FileType::GameDat, None)?;
//! println!("{} bytes, UTF-8: {}", file.bytes().len(), file.is_utf8());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    crypt::{
        customrng::RngData,
        datadecrypt::{self, CRYPT_HEADER_SIZE, SeedIndices, v3_5},
    },
    error::WolfError,
    rng::MsvcRand,
};
use alloc::{borrow::Cow, boxed::Box, vec::Vec};

/// Bytes of the crypt header on a Wolf 2.x map: the whole 20-byte magic is replaced by it.
const MAP_CRYPT_HEADER_SIZE: usize = 20;

/// The most a decompressed data file or save may claim to be. The biggest map, database or save in a
/// hundred contest games is a few MiB, and the LZ4 header's own size check only bounds the claim
/// to 255 times the file, so a few MiB of input could otherwise commit gigabytes of zeros. Parsing
/// multiplies it again - a file of minimal commands takes about 28 times its size as records - so
/// the cap is what keeps one hostile megabyte from asking for gigabytes.
pub(crate) const MAX_DECODED_SIZE: usize = 64 << 20;

/// `len` zero bytes, or `None` when `len` is past [`MAX_DECODED_SIZE`] or there is no memory for
/// it - which a size read off a file must not turn into an abort.
pub(crate) fn try_zeroed(len: usize) -> Option<Vec<u8>> {
    if len > MAX_DECODED_SIZE {
        return None;
    }
    let mut out = Vec::new();
    out.try_reserve_exact(len).ok()?;
    out.resize(len, 0);
    Some(out)
}

/// Whether `data` is a Wolf 2.x map: no magic, and a payload that decrypts to a small version
/// number - a non-zero byte followed by three zeros - where a 3.x map has its own version.
fn is_legacy_map(data: &[u8]) -> bool {
    if crate::rpg::map::MAGIC.check(data).is_some() {
        return false;
    }

    let Some(head) = data.get(MAP_CRYPT_HEADER_SIZE..MAP_CRYPT_HEADER_SIZE + 4) else {
        return false;
    };
    let mut version = [head[0], head[1], head[2], head[3]];

    let indices = FileType::Map.seed_indices();
    datadecrypt::v2_0::decrypt(&mut version, [data[indices[0]], data[indices[1]], data[indices[2]]]);
    version[0] != 0 && version[0] < 0x65 && version[1..] == [0, 0, 0]
}

/// Whether a file carrying the Wolf Pro marker is a Wolf 2.x one after all.
///
/// A 2.x crypt header is random, so any of them can hold the marker. As in [`is_legacy_map`], what
/// tells is the payload: Wolf 2.x decryption leaves the start of a real one, and turns a Pro file
/// into noise, which passes for it less than once in ten million files.
pub(crate) fn is_legacy_lookalike(data: &[u8], file_type: FileType) -> bool {
    let Some(&(mut head)) = data.get(CRYPT_HEADER_SIZE..).and_then(<[u8]>::first_chunk::<9>) else {
        return false;
    };
    // A zero first byte marks a file that is not 2.x-encrypted.
    if data[0] == 0 {
        return false;
    }

    datadecrypt::v2_0::decrypt(&mut head, file_type.seed_indices().map(|index| data[index]));
    let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);

    match file_type {
        // The length of the leading byte run, which is short.
        FileType::GameDat => word(0) < 0x100,
        // A version, the event count, then the first event's indicator or the file's terminator.
        FileType::CommonEvent => match word(1) {
            0 => head[5] >= 0x89,
            count => count < 0x1_0000 && head[5] == 0x8E,
        },
        // A version, the type count, then the first type's separator.
        FileType::DataBase => (1..0x1_0000).contains(&word(1)) && head[5..] == [0xFE, 0xFF, 0xFF, 0xFF],
        // A tileset has no parser to say what its start looks like.
        FileType::Project | FileType::Map | FileType::TileSetData => false,
    }
}

/// Which kind of Wolf data file is being read.
///
/// It selects the seed indices, the Wolf 3.5 salt, and a few one-off quirks in the decode path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileType {
    /// `BasicData/Game.dat`.
    GameDat,
    /// `BasicData/CommonEvent.dat`.
    CommonEvent,
    /// `BasicData/*.dat` databases.
    DataBase,
    /// `BasicData/*.project`, the half of a database pair that cannot be decrypted alone.
    Project,
    /// `MapData/*.mps`.
    Map,
    /// `BasicData/TileSetData.dat`.
    TileSetData,
}

impl FileType {
    /// Whether a file of this kind parses by itself. A database needs its `.project` as well, and a
    /// tileset has no parser.
    #[must_use]
    pub const fn parses_alone(self) -> bool {
        matches!(self, Self::GameDat | Self::CommonEvent | Self::Map)
    }

    /// Which three header bytes this kind's Wolf 2.x seeds come from.
    #[must_use]
    pub const fn seed_indices(self) -> SeedIndices {
        match self {
            Self::GameDat => datadecrypt::GAME_DAT_SEEDS,
            _ => datadecrypt::DEFAULT_SEEDS,
        }
    }

    /// How many bytes this kind's Wolf 2.x crypt header takes. A map's replaces its whole 20-byte
    /// magic; everything else's is 10.
    #[must_use]
    pub const fn crypt_header_size(self) -> usize {
        match self {
            Self::Map => MAP_CRYPT_HEADER_SIZE,
            _ => CRYPT_HEADER_SIZE,
        }
    }

    /// The Wolf 3.5 file kind this maps to, which picks a salt and a replacement magic.
    #[must_use]
    pub const fn pro_v3_kind(self) -> datadecrypt::v3_5::FileKind {
        use datadecrypt::v3_5::FileKind;
        match self {
            Self::GameDat => FileKind::GameDat,
            Self::CommonEvent => FileKind::CommonEvent,
            Self::TileSetData => FileKind::TileSetData,
            _ => FileKind::DataBase,
        }
    }
}

/// A file's magic bytes, plus the one byte that says whether its text is UTF-8.
///
/// Wolf signals the encoding by changing a single byte of the magic to `'U'`. That is the entire
/// mechanism - there is no other marker anywhere in these formats.
#[derive(Clone, Copy, Debug)]
pub struct Magic {
    /// The Shift-JIS form of the magic.
    pub bytes: &'static [u8],
    /// Index into `bytes` that becomes `0x55` in the UTF-8 form.
    pub utf8_index: usize,
}

impl Magic {
    /// The magic as a file writes it: Shift-JIS, or with the UTF-8 marker byte set.
    #[must_use]
    pub fn encoded(&self, is_utf8: bool) -> alloc::vec::Vec<u8> {
        let mut bytes = self.bytes.to_vec();
        if is_utf8 {
            bytes[self.utf8_index] = 0x55;
        }
        bytes
    }

    /// Whether `data` starts with this magic in either form, and which form it was.
    ///
    /// Returns `None` when it matches neither.
    #[must_use]
    pub fn check(&self, data: &[u8]) -> Option<bool> {
        let head = data.get(..self.bytes.len())?;

        if head == self.bytes {
            return Some(false);
        }

        let matches_utf8 = head
            .iter()
            .zip(self.bytes)
            .enumerate()
            .all(|(i, (a, b))| if i == self.utf8_index { *a == 0x55 } else { a == b });

        matches_utf8.then_some(true)
    }
}

/// One layer [`Decoded::load`] peeled off, with whatever it takes to put that layer back.
///
/// Only layers that *changed bytes* appear here. A step that merely moved the payload start -
/// skipping a leading zero, a Wolf 3.1 key block, a Wolf 3.3 header - leaves those bytes in the
/// buffer, where [`Decoded::prefix`] picks them up instead.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Step {
    /// A `.project`'s XOR against the MSVC `rand()` stream, keyed from its sibling `.dat`.
    ProjectXor {
        /// The `srand` seed, as [`Decoded::proj_key`] describes it.
        key: u16,
    },
    /// Wolf 2.x: a crypt header (10 bytes, 20 for a map), dropped, then three XOR passes over
    /// the rest.
    V2_0 {
        /// The dropped header, which is where the seeds come from.
        header: Vec<u8>,
        /// Which three of its bytes the seeds are.
        seed_indices: SeedIndices,
    },
    /// Wolf 3.3: MT19937 over the header, then AES-128-CTR over the body, in place.
    V3_3 {
        /// Which three header bytes seed the MT19937 pass.
        seed_indices: SeedIndices,
    },
    /// Wolf 3.5: the 143-byte Pro header was replaced by a 10-byte synthetic magic.
    V3_5 {
        /// The replaced header, verbatim and already decrypted.
        header: Vec<u8>,
        /// Which kind of file this is, which selects the salt and the magic.
        kind: v3_5::FileKind,
    },
    /// An LZ4 block covering everything after `header_len` bytes of plain header.
    Lz4 {
        /// How many bytes precede the `u32 decoded_size, u32 encoded_size` pair.
        header_len: usize,
    },
}

/// Everything [`Decoded::load`] undid, in the order it undid it.
///
/// Hand this to `rpg::encoder::DataFile` to put a file back together. Walking it backwards and
/// re-applying each step reproduces the original bytes exactly, because every cipher involved is
/// an XOR or CTR stream and so is its own inverse.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Encoding {
    steps: Vec<Step>,
}

impl Encoding {
    /// An encoding that does nothing - the file was already plain.
    #[must_use]
    pub const fn plain() -> Self {
        Self { steps: Vec::new() }
    }

    /// Build one from a step list, outermost layer first.
    #[must_use]
    pub const fn from_steps(steps: Vec<Step>) -> Self {
        Self { steps }
    }

    /// The steps, in the order they were undone.
    #[must_use]
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// Add a step to the end, i.e. innermost.
    pub fn push(&mut self, step: Step) {
        self.steps.push(step);
    }

    /// Whether any layer at all was peeled off.
    #[must_use]
    pub const fn is_plain(&self) -> bool {
        self.steps.is_empty()
    }
}

/// The `srand` seed a [`Decoded::proj_key`] stands for: its 16 bits sign-extended, which restores
/// every bit of the seed the stream reads (those above 24 never reach a byte of output).
pub(crate) const fn project_seed(key: u16) -> u32 {
    key as i16 as u32
}

/// A data file with its encryption and compression undone.
///
/// Owns the decoded bytes, so parsed values can borrow from it rather than copying.
pub struct Decoded<'a> {
    data: Cow<'a, [u8]>,
    file_type: FileType,
    is_utf8: bool,
    was_encrypted: bool,
    proj_key: Option<u16>,
    /// Where the payload starts. Non-zero when a decrypt step left a header in place.
    start: usize,
    encoding: Encoding,
}

impl<'a> Decoded<'a> {
    /// Decrypt and decompress `data`.
    ///
    /// `proj_key` is only used for [`FileType::Project`], which is XOR-obfuscated with a key that
    /// lives in its paired `.dat` - so that file has to be read first, and its
    /// [`Decoded::proj_key`] passed here.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] for a file too short to hold the header its markers claim, and
    /// [`WolfError::Decrypt`] when a decryption step rejects it.
    pub fn load(data: &'a [u8], file_type: FileType, proj_key: Option<u16>) -> Result<Self, WolfError> {
        Self::load_with(data, file_type, proj_key, true)
    }

    /// [`Self::load`] for a file known to be Wolf 2.x, never reading its header as Wolf Pro's.
    ///
    /// A 2.x crypt header is random, so one in a few hundred carries the Pro marker. For maps,
    /// `Game.dat`, common events and databases the payload tells them apart; a tileset has no
    /// parser to say, so `DataFiles::decode_all` takes the
    /// game's other files as the evidence and calls this.
    ///
    /// # Errors
    ///
    /// As [`Self::load`].
    pub fn load_legacy(data: &'a [u8], file_type: FileType) -> Result<Self, WolfError> {
        Self::load_with(data, file_type, None, false)
    }

    /// Whether a Wolf Pro layer was peeled off this file.
    #[must_use]
    pub fn is_pro(&self) -> bool {
        self.encoding
            .steps()
            .iter()
            .any(|step| matches!(step, Step::V3_3 { .. } | Step::V3_5 { .. }))
            // Wolf 3.1 is a 2.x pass plus a key block, and the only 2.x one that sets UTF-8.
            || (self.is_utf8 && self.was_encrypted)
    }

    fn load_with(data: &'a [u8], file_type: FileType, proj_key: Option<u16>, pro: bool) -> Result<Self, WolfError> {
        let mut out = Self {
            data: Cow::Borrowed(data),
            file_type,
            is_utf8: false,
            was_encrypted: false,
            proj_key: None,
            start: 0,
            encoding: Encoding::plain(),
        };

        if file_type == FileType::Project {
            // A project file is pure XOR against the MSVC rand() stream, and unreadable
            // without the key from its sibling.
            if let Some(key) = proj_key {
                let mut buf = data.to_vec();
                MsvcRand::new(project_seed(key)).xor(&mut buf);
                out.data = Cow::Owned(buf);
                out.was_encrypted = true;
                out.encoding.push(Step::ProjectXor { key });
            }
            return Ok(out);
        }

        // A Wolf 2.x map is encrypted like the other types, but its 20-byte crypt header replaces
        // the magic. That header is random, so its second byte is `0x50` (the Pro marker below)
        // once in 256 maps - which is why this is decided by what the payload decrypts to rather
        // than by the header.
        if file_type == FileType::Map && is_legacy_map(data) {
            out.decrypt_v2_0()?;
            return Ok(out);
        }

        // The ProV3 marker takes precedence over everything else.
        if pro && data.len() > 5 && data[1] == 0x50 {
            let crypt_version = data[5];
            if crypt_version < 0x55 {
                // 3.1's header is a 2.x one whose bytes 1, 5 and 7 are fixed. Anything else with
                // a `0x50` at byte 1 is just a 2.x header that happens to have it, and is
                // decrypted as one below.
                if crypt_version == 0x54 && out.byte_at(7) == Some(0x4B) {
                    out.decrypt_v3_1()?;
                    return Ok(out);
                }
            } else if !is_legacy_lookalike(data, file_type) {
                if crypt_version < 0x57 {
                    out.decrypt_v3_3()?;
                    return Ok(out);
                }
                out.decrypt_v3_5()?;
            }
        }

        if file_type == FileType::Map {
            // Wolf 3.5 maps LZ4-pack everything after a 25-byte header.
            if out.byte_at(20).is_some_and(|b| b >= 0x65) {
                out.unpack(25)?;
            }
            if !out.is_utf8 && crate::rpg::map::MAGIC.check(out.bytes()) == Some(true) {
                out.is_utf8 = true;
            }
            return Ok(out);
        }

        // A non-zero first byte is Wolf 2.x's "this file is encrypted" indicator. A file whose
        // bytes already carry its own magic is already plain - that magic's own first byte is
        // non-zero, so it would otherwise look encrypted - while one from before the format grew a
        // magic still needs the 2.x decryption path.
        let indicator = out.byte_at(out.start).unwrap_or(0);
        let already_has_magic = out.data.get(out.start..).is_some_and(|rest| match file_type {
            FileType::DataBase => crate::rpg::database::MAGIC.check(rest).is_some(),
            FileType::CommonEvent => crate::rpg::common_events::MAGIC.check(rest).is_some(),
            FileType::GameDat => crate::rpg::game_dat::MAGIC.check(rest).is_some(),
            _ => false,
        });
        if indicator != 0 && !already_has_magic {
            out.decrypt_v2_0()?;
        } else if indicator == 0 {
            out.start += 1;
        }

        // Both of these LZ4-pack everything after their own header, and the version byte that
        // says so sits past the magic - so the unpack has to happen here rather than up front.
        // Encrypted 2.x files had their magic stripped and a raw `dump_dat(false)` has no leading
        // indicator (`out.start == 0`), so only files with the `0x00` indicator (`out.start == 1`)
        // carry an on-disk LZ4 block.
        if !out.was_encrypted && out.start == 1 {
            let version_at = out.start + 9;
            if file_type == FileType::DataBase && out.byte_at(version_at) == Some(0xC4) {
                out.unpack(version_at + 1)?;
            }

            if file_type == FileType::CommonEvent && out.byte_at(version_at).is_some_and(|v| v == 0x93 || v == 0xCC) {
                out.unpack(version_at + 1)?;
            }
        }

        if !out.is_utf8 && !out.was_encrypted {
            let magic = match file_type {
                FileType::Map => Some(&crate::rpg::map::MAGIC),
                FileType::CommonEvent => Some(&crate::rpg::common_events::MAGIC),
                FileType::DataBase => Some(&crate::rpg::database::MAGIC),
                FileType::GameDat => Some(&crate::rpg::game_dat::MAGIC),
                FileType::Project | FileType::TileSetData => None,
            };
            if let Some(magic) = magic
                && magic.check(out.bytes()) == Some(true)
            {
                out.is_utf8 = true;
            }
        }

        Ok(out)
    }

    /// Copy the bytes if they are still borrowed, so the decoded file can outlive its input.
    #[must_use]
    pub fn into_owned(self) -> Decoded<'static> {
        Decoded {
            data: Cow::Owned(self.data.into_owned()),
            file_type: self.file_type,
            is_utf8: self.is_utf8,
            was_encrypted: self.was_encrypted,
            proj_key: self.proj_key,
            start: self.start,
            encoding: self.encoding,
        }
    }

    /// The decoded bytes, from the start of the payload.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.data[self.start.min(self.data.len())..]
    }

    /// The whole decoded buffer, including any header the decode left in place.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.data
    }

    /// The bytes before the payload: a leading zero, a Wolf 3.1 key block, a Wolf 3.3 header.
    ///
    /// Decryption left these in the buffer rather than consuming them, and re-encoding needs them
    /// back in front of the payload - which is what `rpg::encoder::DataFile` does with them.
    #[must_use]
    pub fn prefix(&self) -> &[u8] {
        &self.data[..self.start.min(self.data.len())]
    }

    /// What [`Self::load`] undid, so it can be redone.
    #[must_use]
    pub const fn encoding(&self) -> &Encoding {
        &self.encoding
    }

    /// Whether the file's text is UTF-8 rather than Shift-JIS.
    ///
    /// Set by the decryption path for Wolf 3.x and from the file's magic for unencrypted files.
    #[must_use]
    pub const fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    /// Whether a decryption step ran, which is what tells a parser its magic was consumed.
    #[must_use]
    pub const fn was_encrypted(&self) -> bool {
        self.was_encrypted
    }

    /// Refuse a payload that opens with this file's magic when decryption consumed the magic.
    ///
    /// A dump made without the `was_encrypted` flag carries a magic the format has no room for:
    /// it re-encodes without error into a file nothing can read back.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] for such a payload.
    pub fn check_payload(&self, payload: &[u8]) -> Result<(), WolfError> {
        use crate::rpg::{common_events, database, game_dat, map};

        let magic = match self.file_type {
            FileType::Map => map::MAGIC,
            FileType::CommonEvent => common_events::MAGIC,
            FileType::DataBase => database::MAGIC,
            FileType::GameDat => game_dat::MAGIC,
            FileType::Project | FileType::TileSetData => return Ok(()),
        };
        WolfError::require(
            !self.was_encrypted || magic.check(payload).is_none(),
            "payload starts with the file's magic, but decryption consumed it: dump with `was_encrypted`",
        )
    }

    /// The key this file's paired `.project` needs, if it carried one.
    ///
    /// It is the `srand` seed with its high bits dropped, so what the file stores is not always
    /// what this returns: Wolf 3.1's key byte comes back sign-extended (`0xE3` is `0xFFE3`) and
    /// Wolf 3.3's zero-extended. Pass it back to [`Self::load`] unchanged.
    #[must_use]
    pub const fn proj_key(&self) -> Option<u16> {
        self.proj_key
    }

    /// Which kind of file this is.
    #[must_use]
    pub const fn file_type(&self) -> FileType {
        self.file_type
    }

    /// A cursor over the payload.
    #[must_use]
    pub fn cursor(&self) -> Cursor<'_> {
        Cursor::new(self.bytes(), self.is_utf8)
    }

    fn byte_at(&self, at: usize) -> Option<u8> {
        self.data.get(at).copied()
    }

    /// Undo the LZ4 layer, keeping the `header` bytes before it verbatim so offsets still line up.
    fn unpack(&mut self, header: usize) -> Result<(), WolfError> {
        let sizes = self
            .data
            .get(header..header + 8)
            .ok_or(WolfError::Truncated { what: "LZ4 header" })?;

        let decoded_size = u32::from_le_bytes([sizes[0], sizes[1], sizes[2], sizes[3]]) as usize;
        let encoded_size = u32::from_le_bytes([sizes[4], sizes[5], sizes[6], sizes[7]]) as usize;

        let body = self
            .data
            .get(header + 8..(header + 8).saturating_add(encoded_size))
            .ok_or(WolfError::Truncated { what: "LZ4 block" })?;

        // An LZ4 block cannot expand a byte into more than 255, so a size beyond that is a lie that
        // must not become an allocation.
        if decoded_size > encoded_size.saturating_mul(255) {
            return Err(WolfError::Decrypt {
                what: "LZ4 declared size exceeds what its block could ever decode to",
            });
        }

        let len = header.checked_add(decoded_size).ok_or(WolfError::Decrypt {
            what: "LZ4 declared size",
        })?;
        let mut out = try_zeroed(len).ok_or(WolfError::Decrypt {
            what: "LZ4 declared size cannot be allocated",
        })?;
        out[..header].copy_from_slice(&self.data[..header]);

        if lz4_flex::block::decompress_into(body, &mut out[header..]).ok() != Some(decoded_size) {
            return Err(WolfError::Decrypt {
                what: "LZ4 decompression failed",
            });
        }

        self.data = Cow::Owned(out);
        self.encoding.push(Step::Lz4 { header_len: header });
        Ok(())
    }

    /// Wolf 2.x: a crypt header, then three `rand()`-keyed XOR passes over the rest.
    fn decrypt_v2_0(&mut self) -> Result<(), WolfError> {
        let header_size = self.file_type.crypt_header_size();
        let header = self
            .data
            .get(self.start..self.start + header_size)
            .ok_or(WolfError::Truncated { what: "crypt header" })?;

        let indices = self.file_type.seed_indices();
        let seeds = [header[indices[0]], header[indices[1]], header[indices[2]]];
        let kept = header.to_vec();

        let mut buf = self.data[self.start + header_size..].to_vec();
        datadecrypt::v2_0::decrypt(&mut buf, seeds);

        self.data = Cow::Owned(buf);
        self.start = 0;
        self.was_encrypted = true;
        self.encoding.push(Step::V2_0 {
            header: kept,
            seed_indices: indices,
        });
        Ok(())
    }

    /// Wolf 3.1: the 2.x scheme, then a key block whose first byte keys the paired `.project`.
    fn decrypt_v3_1(&mut self) -> Result<(), WolfError> {
        if self.byte_at(0).unwrap_or(0) != 0 {
            self.decrypt_v2_0()?;
        }

        self.was_encrypted = true;
        self.is_utf8 = true;

        // Five bytes, then the key block's length.
        let at = 5;
        let size = self
            .data
            .get(at..at + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
            .ok_or(WolfError::Truncated {
                what: "project key size",
            })?;
        if size == 0 {
            return Err(WolfError::Malformed {
                what: "empty project key block",
                offset: at as u32,
            });
        }
        let key_end = (at + 4).checked_add(size).ok_or(WolfError::Truncated {
            what: "project key block",
        })?;
        if key_end > self.data.len() {
            return Err(WolfError::Truncated {
                what: "project key block",
            });
        }

        if self.file_type != FileType::GameDat {
            // Wolf 3.1 holds the key in a signed `char`, so `srand` sees it sign-extended.
            self.proj_key = self.byte_at(at + 4).map(|key| i16::from(key as i8) as u16);
        }

        self.start = key_end;
        Ok(())
    }

    /// Wolf 3.3: MT19937 over the header, then AES-128-CTR over the body.
    fn decrypt_v3_3(&mut self) -> Result<(), WolfError> {
        let mut buf = self.data.to_vec();
        let mut rd = Box::new(RngData::new());

        datadecrypt::v3_3::decrypt(&mut buf, &mut rd, self.file_type.seed_indices()).ok_or(WolfError::Decrypt {
            what: "Wolf 3.3 decryption failed",
        })?;

        // Unlike 3.1's, this key reaches `srand` zero-extended (the 3.396 editor's keys 0x87, 0x90
        // and 0xB3 all need it).
        self.proj_key = buf.get(0x14).copied().map(u16::from);
        self.data = Cow::Owned(buf);
        self.start = 143;
        self.was_encrypted = true;
        self.is_utf8 = true;
        self.encoding.push(Step::V3_3 {
            seed_indices: self.file_type.seed_indices(),
        });
        Ok(())
    }

    /// Wolf 3.5: xorshift32 over the header, then AES-128-CTR keyed from a salted SHA-512.
    ///
    /// This one rebuilds the file's magic rather than consuming it, so `was_encrypted` stays
    /// false and the parser goes on to verify the magic as if the file had never been encrypted.
    fn decrypt_v3_5(&mut self) -> Result<(), WolfError> {
        let mut buf = self.data.to_vec();
        let kind = self.file_type.pro_v3_kind();

        let strip = datadecrypt::v3_5::decrypt(&mut buf, kind).ok_or(WolfError::Decrypt {
            what: "Wolf 3.5 decryption failed",
        })?;

        let magic = kind.magic();
        let mut out = Vec::with_capacity(magic.len() + buf.len() - strip);
        out.extend_from_slice(magic);
        out.extend_from_slice(&buf[strip..]);

        self.encoding.push(Step::V3_5 {
            header: buf[..strip].to_vec(),
            kind,
        });

        self.data = Cow::Owned(out);
        self.start = 0;
        self.proj_key = Some(0);
        self.is_utf8 = true;
        Ok(())
    }
}

/// A bounds-checked reader over a decoded file.
///
/// Every integer is little-endian, and every string is a length-prefixed byte run - **not**
/// transcoded. See [`Cursor::read_str`].
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
    is_utf8: bool,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `data`.
    #[must_use]
    pub const fn new(data: &'a [u8], is_utf8: bool) -> Self {
        Self {
            data,
            offset: 0,
            is_utf8,
        }
    }

    /// How far in the cursor is.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Bytes left to read.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.data.len() - self.offset
    }

    /// Whether everything has been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Whether this file's text is UTF-8 rather than Shift-JIS.
    #[must_use]
    pub const fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    /// Move to an absolute offset.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] past the end of the data.
    pub const fn seek(&mut self, to: usize) -> Result<(), WolfError> {
        if to > self.data.len() {
            return Err(WolfError::Truncated { what: "seek past end" });
        }
        self.offset = to;
        Ok(())
    }

    /// Skip `count` bytes.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] past the end of the data.
    pub const fn skip(&mut self, count: usize) -> Result<(), WolfError> {
        self.seek(self.offset.saturating_add(count))
    }

    /// How much to reserve for `count` items of `T`: a lying count must not reserve more memory
    /// than the data left to read takes up.
    pub(crate) fn capacity_for<T>(&self, count: usize) -> usize {
        count.min(self.remaining() / core::mem::size_of::<T>().max(1))
    }

    /// The next byte without consuming it.
    #[must_use]
    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.offset).copied()
    }

    /// Whether the upcoming bytes match `magic`, without consuming them.
    ///
    /// For a format whose oldest generation dropped the magic entirely, this is how a parser
    /// tells the two apart before committing to either reading path.
    #[must_use]
    pub fn has_magic(&self, magic: &Magic) -> bool {
        self.data
            .get(self.offset..)
            .is_some_and(|rest| magic.check(rest).is_some())
    }

    /// Read one byte.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data.
    pub fn u8(&mut self) -> Result<u8, WolfError> {
        let byte = self.peek().ok_or(WolfError::Truncated { what: "u8" })?;
        self.offset += 1;
        Ok(byte)
    }

    /// Read a little-endian `u16`.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data.
    pub fn u16(&mut self) -> Result<u16, WolfError> {
        let bytes = self.bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Read a little-endian `u32`.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data.
    pub fn u32(&mut self) -> Result<u32, WolfError> {
        let bytes = self.bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Read a little-endian `u64`.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data.
    pub fn u64(&mut self) -> Result<u64, WolfError> {
        let bytes = self.bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Read `count` raw bytes.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] past the end of the data.
    pub fn bytes(&mut self, count: usize) -> Result<&'a [u8], WolfError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(WolfError::Truncated { what: "byte run" })?;
        let out = self
            .data
            .get(self.offset..end)
            .ok_or(WolfError::Truncated { what: "byte run" })?;
        self.offset = end;
        Ok(out)
    }

    /// Read a length-prefixed string, **without transcoding it**.
    ///
    /// What comes back is exactly what was on disk, minus the trailing NUL the format includes in
    /// its own length. Whether those bytes are Shift-JIS or UTF-8 is [`Cursor::is_utf8`]; decode
    /// with `encoding_rs` or whatever suits once you know.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] past the end of the data, and [`WolfError::Malformed`] for a
    /// zero length, which the format never writes - even an empty string is stored as one NUL.
    pub fn read_str(&mut self) -> Result<&'a [u8], WolfError> {
        let size = self.u32()? as usize;
        if size == 0 {
            return Err(WolfError::Malformed {
                what: "zero-length string",
                offset: self.offset as u32,
            });
        }

        let raw = self.bytes(size)?;
        Ok(match raw.last() {
            Some(0) => &raw[..raw.len() - 1],
            _ => raw,
        })
    }

    /// Read a `u32`-counted run of bytes.
    ///
    /// # Errors
    ///
    /// As [`Cursor::bytes`].
    pub fn read_byte_array(&mut self) -> Result<&'a [u8], WolfError> {
        let count = self.u32()? as usize;
        self.bytes(count)
    }

    /// Read a `u32`-counted list of `u32`s.
    ///
    /// # Errors
    ///
    /// As [`Cursor::u32`].
    pub fn read_int_array(&mut self) -> Result<Vec<u32>, WolfError> {
        let count = self.u32()? as usize;
        (0..count).map(|_| self.u32()).collect()
    }

    /// Read a `u32`-counted list of strings.
    ///
    /// # Errors
    ///
    /// As [`Cursor::read_str`].
    pub fn read_string_array(&mut self) -> Result<Vec<&'a [u8]>, WolfError> {
        let count = self.u32()? as usize;
        (0..count).map(|_| self.read_str()).collect()
    }

    /// Consume `magic` and record which encoding form it was in.
    ///
    /// # Errors
    ///
    /// [`WolfError::BadMagic`] when neither form matches.
    pub fn verify_magic(&mut self, magic: &Magic) -> Result<(), WolfError> {
        let head = self.bytes(magic.bytes.len())?;
        let utf8 = magic.check(head).ok_or(WolfError::BadMagic)?;
        self.is_utf8 = utf8;
        Ok(())
    }

    /// Consume `expected`, failing if the bytes differ.
    ///
    /// # Errors
    ///
    /// [`WolfError::Malformed`] when they do.
    pub fn expect(&mut self, expected: &[u8], what: &'static str) -> Result<(), WolfError> {
        let offset = self.offset as u32;
        if self.bytes(expected.len())? == expected {
            Ok(())
        } else {
            Err(WolfError::Malformed { what, offset })
        }
    }

    /// Consume one byte and check its value.
    ///
    /// # Errors
    ///
    /// [`WolfError::Malformed`] when it differs.
    pub fn expect_u8(&mut self, expected: u8, what: &'static str) -> Result<(), WolfError> {
        let offset = self.offset as u32;
        if self.u8()? == expected {
            Ok(())
        } else {
            Err(WolfError::Malformed { what, offset })
        }
    }
}

/// A writer over a data file being built - the mirror of [`Cursor`].
///
/// Nothing here can fail: every field is written as it stands, so a value that came out of a
/// [`Cursor`] goes back in unchanged. Where the format stores a count, the count comes from the
/// data being written rather than from anything remembered, so an edited model stays consistent.
#[derive(Clone, Debug, Default)]
pub struct Sink {
    data: Vec<u8>,
    is_utf8: bool,
}

impl Sink {
    /// An empty sink for a file whose text is UTF-8 or Shift-JIS.
    #[must_use]
    pub const fn new(is_utf8: bool) -> Self {
        Self {
            data: Vec::new(),
            is_utf8,
        }
    }

    /// As [`Sink::new`], with room for `capacity` bytes reserved up front.
    #[must_use]
    pub fn with_capacity(capacity: usize, is_utf8: bool) -> Self {
        Self {
            data: Vec::with_capacity(capacity),
            is_utf8,
        }
    }

    /// Try to reserve room for `additional` more bytes without aborting on allocation failure.
    ///
    /// # Errors
    ///
    /// [`alloc::collections::TryReserveError`] when the allocator cannot grow the buffer.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), alloc::collections::TryReserveError> {
        self.data.try_reserve(additional)
    }

    /// Whether this file's text is UTF-8 rather than Shift-JIS.
    #[must_use]
    pub const fn is_utf8(&self) -> bool {
        self.is_utf8
    }

    /// How many bytes have been written.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.data.len()
    }

    /// Whether nothing has been written yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// What has been written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// The finished file.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.data
    }

    /// Reserve room for `additional` more bytes.
    pub fn reserve(&mut self, additional: usize) {
        self.data.reserve(additional);
    }

    /// Write one byte.
    pub fn u8(&mut self, value: u8) {
        self.data.push(value);
    }

    /// Write a little-endian `u16`.
    pub fn u16(&mut self, value: u16) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a little-endian `u32`.
    pub fn u32(&mut self, value: u32) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a little-endian `u64`.
    pub fn u64(&mut self, value: u64) {
        self.data.extend_from_slice(&value.to_le_bytes());
    }

    /// Write raw bytes.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Write a length-prefixed string, appending the trailing NUL the format counts.
    ///
    /// The bytes go out exactly as given - this never transcodes, just as
    /// [`Cursor::read_str`] never does.
    pub fn write_str(&mut self, text: &[u8]) {
        self.u32(text.len() as u32 + 1);
        self.data.extend_from_slice(text);
        self.data.push(0);
    }

    /// Write a `u32`-counted run of bytes.
    pub fn write_byte_array(&mut self, bytes: &[u8]) {
        self.u32(bytes.len() as u32);
        self.data.extend_from_slice(bytes);
    }

    /// Write a `u32`-counted list of `u32`s.
    pub fn write_int_array(&mut self, values: &[u32]) {
        self.u32(values.len() as u32);
        for value in values {
            self.u32(*value);
        }
    }

    /// Write a `u32`-counted list of strings.
    pub fn write_string_array<B: AsRef<[u8]>>(&mut self, values: &[B]) {
        self.u32(values.len() as u32);
        for value in values {
            self.write_str(value.as_ref());
        }
    }

    /// Write a magic in whichever form this sink's encoding calls for.
    pub fn write_magic(&mut self, magic: &Magic) {
        let start = self.data.len();
        self.data.extend_from_slice(magic.bytes);
        if self.is_utf8 {
            self.data[start + magic.utf8_index] = 0x55;
        }
    }
}
