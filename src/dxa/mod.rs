//! Read and write DXA archives such as `Data.wolf`.
//!
//! Use [`detect::open`] to try known keys or [`Archive::open`] with a specific key.
//! Browse [`Archive::entries`] and call [`Archive::read`] for the files you need.
//! Paths are bytes in the archive's code page. To edit a copy, use [`Archive::rebuild`].
//!
//! ```no_run
//! use fenriir::dxa::detect;
//!
//! let bytes = std::fs::read("Data.wolf")?;
//! let (archive, _) = detect::open(&bytes, &[])?;
//! for entry in archive.entries() {
//!     if entry.path.ends_with(b".mps") {
//!         let map = archive.read(entry)?;
//!         println!("{} bytes", map.len());
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod builder;
pub mod detect;
pub mod header;
pub mod huffman;
pub mod key;
pub mod lzss;

use crate::{
    crypt::{
        aes::{self, RoundKey},
        chacha20,
        dxarckey::cc2,
        keystream::{self, SpecialKey},
    },
    error::DxaError,
    rng::XorShift32,
    rpg::coder::MAX_DECODED_SIZE,
};
use alloc::{borrow::Cow, boxed::Box, vec, vec::Vec};
use header::{Directory, FileHead, Generation, Head, Name};

/// The 62-byte notice Wolf prepends to some data files to discourage extraction.
///
/// v8's extractor strips it back off, so a file that carries it is delivered without it. The
/// older generations know nothing about it and leave it in place.
const ANTI_UNPACK: &[u8; 62] = b"Extracting data from encrypted files violates the guidelines.\0";

/// The filenames the anti-extraction notice is stripped from, compared ignoring case.
const ANTI_UNPACK_FILES: [&[u8]; 4] = [b"game.dat", b"cdatabase.dat", b"database.dat", b"commonevent.dat"];

/// ChaCha20 key and nonce for crypt version `0x64`, which ignores the archive's key string.
const CC20_DEFAULT_KEY: [u8; 32] = [
    0xC9, 0x82, 0xF8, 0xB4, 0x2C, 0x93, 0x9E, 0x83, 0x0E, 0xBC, 0xBC, 0x92, 0x68, 0x8D, 0x59, 0xA1, 0x4A, 0x9E, 0x7F,
    0xB0, 0xAC, 0xAF, 0x1D, 0x8F, 0x8E, 0xB8, 0x3B, 0x9E, 0xE8, 0x89, 0xD9, 0xAD,
];
const CC20_DEFAULT_NONCE: [u8; 12] = [0xFF, 0xBC, 0x2D, 0xAB, 0x9D, 0x8B, 0x0F, 0xB4, 0xBB, 0x9A, 0x69, 0x85];

/// The key pre-v2 archives were obfuscated with, which DxLib falls back to when the derived one
/// does not produce a valid header.
const LEGACY_KEY: [u8; key::KEY_BYTES_V5] = [0xFF; key::KEY_BYTES_V5];

/// The deepest directory nesting an archive may have. It also bounds the recursive writer.
const MAX_DEPTH: usize = 256;
/// The longest path an entry may have.
const MAX_PATH: usize = 4096;
/// The most bytes all paths of an archive may take together. Many records can share one long name, so a few KB of
/// compressed tables could otherwise ask for gigabytes of paths.
const MAX_PATH_BYTES: usize = 64 << 20;
/// The largest file that is LZ-compressed, or decompressed: a few bytes of stream can declare
/// gigabytes. An LZ stream records its lengths in 32 bits, and half that leaves room for expansion.
const MAX_LZ_FILE: u64 = (u32::MAX / 2) as u64;

/// Which cipher stands between the archive's bytes and its contents.
///
/// DxLib keeps this in three file-scope globals set during `DecodeArchive`; making it a value the
/// archive owns is what lets two archives be read at once.
enum Cipher {
    /// The plain rolling XOR - 7 bytes in v8, 12 in the older generations.
    Xor,
    /// Wolf 3.31+'s 768-byte keystream table. The per-file key is ignored.
    Wolf { key: Box<SpecialKey>, crypt_version: u16 },
    /// ChaCha20, for crypt versions `0x64` and `0xC8`. The per-file key is ignored.
    ChaCha { key: [u8; 32], nonce: [u8; 12] },
}

impl Cipher {
    /// The cipher a crypt version selects for file data.
    ///
    /// Shared by the reader and by [`builder`], so an archive is written with exactly the cipher
    /// it would be read with.
    ///
    /// # Errors
    ///
    /// [`DxaError::Undecryptable`] when a ChaCha20 version's key buffer is too short to hold the
    /// key and nonce it is supposed to carry.
    fn for_crypt(crypt_version: u16, key_raw: &[u8], password: &[u8; 15]) -> Result<Self, DxaError> {
        if crypt_version == 0x64 || crypt_version == 0xC8 {
            let (key, nonce) = if crypt_version == 0xC8 {
                // Raw bytes, not the strlen view: a derived CC2 key is binary and may hold NULs.
                // The derivation also leaves a two-byte gap between key and nonce.
                let key = key_raw
                    .get(cc2::CHACHA_KEY)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(DxaError::Undecryptable { what: "ChaCha20 key" })?;
                let nonce = key_raw
                    .get(cc2::CHACHA_NONCE)
                    .and_then(|s| s.try_into().ok())
                    .ok_or(DxaError::Undecryptable { what: "ChaCha20 nonce" })?;
                (key, nonce)
            } else {
                (CC20_DEFAULT_KEY, CC20_DEFAULT_NONCE)
            };
            return Ok(Self::ChaCha { key, nonce });
        }

        if !uses_new_crypt(crypt_version) {
            return Ok(Self::Xor);
        }

        let mut key = Box::new(keystream::special_key());
        keystream::init_key(
            &mut key,
            crypt_version,
            password,
            pro_key(crypt_version, key_raw).as_ref(),
            false,
            key_text(key_raw),
        );
        Ok(Self::Wolf { key, crypt_version })
    }

    /// Decrypt `data`, which sits at logical stream position `position`.
    fn apply(&self, data: &mut [u8], position: u64, file_key: &[u8]) {
        match self {
            Self::Xor => key::apply(data, file_key, position),
            Self::Wolf { key, crypt_version } => keystream::apply(key, data, position as i64, *crypt_version),
            Self::ChaCha { key, nonce } => chacha20::Cipher::new(key, nonce).apply_at(position, data),
        }
    }
}

/// Whether this crypt version wraps the whole archive in Wolf's own layer.
const fn uses_new_crypt(crypt_version: u16) -> bool {
    (crypt_version >= 331 && crypt_version < 1000) || crypt_version >= 1010
}

/// The part of a key buffer DxLib reads as the key string: up to the first NUL, capped at
/// [`key::KEY_STRING_MAX`].
fn key_text(key_raw: &[u8]) -> &[u8] {
    let len = key_raw
        .iter()
        .position(|b| *b == 0)
        .unwrap_or(key_raw.len())
        .min(key::KEY_STRING_MAX);
    &key_raw[..len]
}

/// Wolf Pro appends four extra key bytes after the key string's NUL.
///
/// DxLib finds them at `KeyString_ + KeyStringBytes + 1` - one past the *capped* strlen, in the
/// caller's original buffer - so this has to see that buffer, not the truncated key string.
fn pro_key(crypt_version: u16, key_raw: &[u8]) -> Option<[u8; 4]> {
    if crypt_version < 1010 {
        return None;
    }
    let at = key_text(key_raw).len() + 1;
    key_raw.get(at..at + 4).and_then(|s| s.try_into().ok())
}

/// The keystream table of the first pass over a whole archive, which is salted with the key string.
///
/// # Errors
///
/// [`DxaError::Undecryptable`] for an empty key, which has nothing to build the salt from. Only
/// crypt version `0x15E`, salted with a literal, can do without one.
fn body_key(crypt_version: u16, password: &[u8; 15], key_raw: &[u8]) -> Result<Box<SpecialKey>, DxaError> {
    let key_string = key_text(key_raw);
    if key_string.is_empty() && crypt_version != 0x15E {
        return Err(DxaError::Undecryptable {
            what: "this crypt version needs a key",
        });
    }

    let mut special = Box::new(keystream::special_key());
    keystream::init_key(&mut special, crypt_version, password, None, true, key_string);
    Ok(special)
}

/// A file's XOR key, in the widest form any generation needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileKey {
    bytes: [u8; key::KEY_BYTES_V5],
    len: usize,
}

impl FileKey {
    /// No key at all, for archives flagged `NO_KEY`.
    const NONE: Self = Self {
        bytes: [0; key::KEY_BYTES_V5],
        len: 0,
    };

    fn v8(key: [u8; key::KEY_BYTES_V8]) -> Self {
        let mut bytes = [0; key::KEY_BYTES_V5];
        bytes[..key::KEY_BYTES_V8].copy_from_slice(&key);
        Self {
            bytes,
            len: key::KEY_BYTES_V8,
        }
    }

    const fn v5(bytes: [u8; key::KEY_BYTES_V5]) -> Self {
        Self {
            bytes,
            len: key::KEY_BYTES_V5,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// One file in an archive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Path within the archive, `/`-separated, as raw bytes in the archive's code page.
    pub path: Vec<u8>,
    /// Size of the file as the archive stores it, once decompressed.
    ///
    /// Usually what [`Archive::read`] returns, but not always: v8 strips Wolf's anti-extraction
    /// notice from a few data files, so those come back 62 bytes shorter than this.
    pub size: u64,
    head: FileHead,
    file_key: FileKey,
    /// Where the record sits: its directory's offset in the directory table, then its own in the file table. Unique
    /// to the record, unlike its name and data addresses, which a corrupt table can repeat.
    record: (usize, usize),
}

impl Entry {
    /// This entry's raw file-table record, including its on-disk (still compressed) sizes.
    #[must_use]
    pub const fn head(&self) -> &FileHead {
        &self.head
    }
}

impl Archive<'_> {
    /// Offset [`FileHead::data_address`] is relative to, so a caller can turn an entry's address
    /// into a position in the archive's own bytes.
    #[must_use]
    pub const fn data_start(&self) -> u64 {
        self.head.data_start
    }

    /// This archive's format version, as its header declares it.
    #[must_use]
    pub const fn version(&self) -> u16 {
        self.head.version
    }
}

/// What [`Archive::decrypt_archive`] hands back: the archive bytes, its header and its cipher - or no
/// cipher when DxLib itself reads the archive as empty.
type Decrypted<'a> = (Cow<'a, [u8]>, Head, Option<Cipher>);
/// What [`Archive::decrypt_wolf_archive`] hands back: the decrypted bytes, header and special key,
/// the key being absent for an archive DxLib reads as empty.
type WolfDecrypted = (Vec<u8>, Head, Option<Box<SpecialKey>>);

/// An opened archive: a parsed index plus whatever is needed to decrypt its contents.
pub struct Archive<'a> {
    /// The archive bytes. Owned when a whole-archive cipher had to be undone first.
    data: Cow<'a, [u8]>,
    head: Head,
    cipher: Cipher,
    entries: Vec<Entry>,
    /// The archive key buffer exactly as given, kept so [`Archive::rebuild`] can re-derive the
    /// per-file keys and carry a Pro key's trailing bytes over.
    key_string: Vec<u8>,
    /// The decoded name/file/directory block, kept so [`Archive::rebuild`] can walk the tree
    /// again - [`Archive::index`] flattens it and loses both the nesting and the table order.
    block: Vec<u8>,
}

impl<'a> Archive<'a> {
    /// Open an archive and index it.
    ///
    /// `key_string` is the archive's key - one of the built-in Wolf keys, or a Pro key derived
    /// from the game's own files. As in DxLib, the key string proper ends at its first NUL and at
    /// 63 bytes, but the buffer is not cut there: Wolf Pro reads four more key bytes after that
    /// NUL (crypt version 1010+), and the ChaCha20 Pro variant (`0xC8`) takes its key and nonce
    /// from the first 46 raw bytes. Pass [`crate::pro::ArchiveKey::key_buffer`] for a Pro game.
    ///
    /// The whole archive is indexed here but no file data is touched, so this is cheap even for a
    /// 40 MB archive - unless the archive uses a whole-file cipher, which forces one owned copy.
    ///
    /// # Errors
    ///
    /// [`DxaError::BadMagic`] or [`DxaError::UnsupportedVersion`] if this is not a DXA archive,
    /// [`DxaError::Truncated`] if it is cut short, and [`DxaError::Corrupt`] if its tables do not
    /// hang together - which is also what a **wrong key** looks like.
    pub fn open(data: &'a [u8], key_string: &[u8]) -> Result<Self, DxaError> {
        Self::open_cow(Cow::Borrowed(data), key_string)
    }

    /// [`Self::open`] for an archive that keeps its bytes. A whole-file cipher is undone in the
    /// buffer itself, so nothing is copied.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_owned(data: Vec<u8>, key_string: &[u8]) -> Result<Archive<'static>, DxaError> {
        Archive::open_cow(Cow::Owned(data), key_string)
    }

    fn open_cow(data: Cow<'a, [u8]>, key_string: &[u8]) -> Result<Self, DxaError> {
        // DxLib measures the key with strlen and then caps it - but keeps the original buffer
        // around for the Pro bytes, so both views are needed.
        let key_raw = key_string;
        let key_string = key_text(key_raw);

        let (head, archive_key) = Self::parse_head(&data, key_string)?;

        // DxLib's `DecodeArchive` gives up before touching the header block at all when a
        // new-crypt archive's body is under 0x400 bytes - it returns success with nothing
        // extracted, rather than an error. Match that: report an empty archive instead of
        // propagating a decrypt failure for something DxLib itself cannot read either.
        let (data, head, cipher) = Self::decrypt_archive(data, head, key_raw)?;
        let Some(cipher) = cipher else {
            return Ok(Self {
                data,
                head,
                cipher: Cipher::Xor,
                entries: Vec::new(),
                key_string: key_raw.to_vec(),
                block: Vec::new(),
            });
        };
        let block = Self::read_header_block(&data, &head, &cipher, archive_key)?;

        let mut archive = Self {
            data,
            head,
            cipher,
            entries: Vec::new(),
            key_string: key_raw.to_vec(),
            block,
        };

        let block = core::mem::take(&mut archive.block);
        archive.index(&block, key_string, archive_key)?;
        archive.block = block;

        Ok(archive)
    }

    /// Let go of the borrowed bytes. Pass them to [`Archive::attach`] before reading anything.
    pub(crate) fn detach(self) -> Archive<'static> {
        Archive {
            data: match self.data {
                Cow::Owned(data) => Cow::Owned(data),
                Cow::Borrowed(_) => Cow::Borrowed(&[]),
            },
            head: self.head,
            cipher: self.cipher,
            entries: self.entries,
            key_string: self.key_string,
            block: self.block,
        }
    }

    /// Give a detached archive the buffer it was opened from, unless it already owns a decrypted
    /// one.
    pub(crate) fn attach(mut self, data: Vec<u8>) -> Self {
        if matches!(self.data, Cow::Borrowed(_)) {
            self.data = Cow::Owned(data);
        }
        self
    }

    /// The archive's parsed header.
    #[must_use]
    pub const fn head(&self) -> &Head {
        &self.head
    }

    /// Which format generation this archive is.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.head.generation
    }

    /// The code page filenames are stored in - 932 for Shift-JIS, or 0 in archives predating v4.
    #[must_use]
    pub const fn char_code_format(&self) -> u32 {
        self.head.char_code_format
    }

    /// Every file in the archive, in the order the tables list them.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Read the header, working out which generation this is on the way.
    ///
    /// v7/v8 store it in the clear. v1-v6 XOR it with the archive key at position 0, so those are
    /// recognised by decoding and re-checking the magic - and, failing that, by DxLib's fallback
    /// to an all-`0xFF` key, which is how pre-v2 archives were obfuscated.
    ///
    /// Returns the header and the archive-wide key its generation uses.
    fn parse_head(data: &[u8], key_string: &[u8]) -> Result<(Head, FileKey), DxaError> {
        if let Ok(head) = Head::parse(data)
            && matches!(head.generation, Generation::V8)
        {
            return Ok((head, FileKey::v8(key::create_v8(key_string))));
        }

        let derived = key::create_v5(key_string);
        for candidate in [derived, LEGACY_KEY] {
            // A v6 header is the longest of the obfuscated ones.
            let take = data.len().min(Generation::V6.head_size());
            let mut buf = [0u8; 48];
            buf[..take].copy_from_slice(&data[..take]);
            key::apply(&mut buf[..take], &candidate, 0);

            if let Ok(head) = Head::parse(&buf[..take])
                && !matches!(head.generation, Generation::V8)
            {
                return Ok((head, FileKey::v5(candidate)));
            }
        }

        // Report whatever the plaintext read had to say, which is the useful message for a file
        // that is not an archive at all.
        Err(Head::parse(data).err().unwrap_or(DxaError::BadMagic))
    }

    /// Undo any whole-archive cipher, returning the usable bytes and the cipher for file data.
    ///
    /// No cipher means DxLib itself cannot read this archive (a new-crypt body under 0x400 bytes)
    /// and reports an empty extraction rather than an error - see [`Self::open`].
    fn decrypt_archive(data: Cow<'a, [u8]>, head: Head, key_raw: &[u8]) -> Result<Decrypted<'a>, DxaError> {
        // Only v8 carries Wolf's crypt version; the older generations are always plain XOR.
        let crypt_version = head.crypt_version();

        if !uses_new_crypt(crypt_version) {
            let cipher = Cipher::for_crypt(crypt_version, key_raw, &head.reserve)?;
            return Ok((data, head, Some(cipher)));
        }

        // Copies only when the bytes are borrowed.
        let (decrypted, head, key) = Self::decrypt_wolf_archive(data.into_owned(), head, key_raw)?;
        let cipher = key.map(|key| Cipher::Wolf { key, crypt_version });
        Ok((Cow::Owned(decrypted), head, cipher))
    }

    /// The Wolf 3.31+ whole-archive layer: descramble the header's addresses, then AES-decrypt a
    /// slice of the body and the whole trailing table block.
    ///
    /// DxLib does this by writing a file called `decrypt_temp` into the current directory and
    /// reopening it. Here it is a buffer.
    ///
    /// Works on `out` in place. The key is `None` when the body is under 0x400 bytes: DxLib's own
    /// `DecodeArchive` gives up at that point without touching the header block, and reports
    /// success with nothing extracted.
    fn decrypt_wolf_archive(mut out: Vec<u8>, head: Head, key_raw: &[u8]) -> Result<WolfDecrypted, DxaError> {
        let crypt_version = head.crypt_version();
        let password = head.reserve;
        let head_size = Generation::V8.head_size();

        if out.len() < head_size {
            return Err(DxaError::Truncated {
                what: "encrypted archive",
            });
        }

        // The header's four address fields are scrambled; everything below needs them.
        keystream::crypt_addresses(&mut out[..head_size], &password, crypt_version);
        let head = Head::parse(&out)?;

        let pro_key = pro_key(crypt_version, key_raw);
        let key_string = key_text(key_raw);

        // DxLib passes no Pro key to this pass (`DXArchive.cpp`'s `initWolfCrypt(..., nullptr,
        // pFileData, 64, size - 64, true, KeyString_)`); only AES and the file-data table get it.
        let special = body_key(crypt_version, &password, key_raw)?;
        // DxLib passes `end = size - 64` to `wolfCrypt`, which turns into `length = end - start`
        // - so this stops 64 bytes short of the buffer's true end, not at it.
        // An archive under twice the header size has no such range; it's under 0x400 bytes too,
        // so it's reported empty below.
        let end = out.len().saturating_sub(head_size);
        if let Some(body) = out.get_mut(head_size..end) {
            keystream::apply(&special, body, 64, crypt_version);
        }

        let mut round_key: RoundKey = aes::round_key();
        aes::init_aes128(
            &mut round_key,
            &password,
            pro_key.as_ref().unwrap_or(&[0; 4]),
            crypt_version,
        );

        let rest = out.len() - head_size;
        if rest < 0x400 {
            return Ok((out, head, None));
        }

        let body_size = Self::wolf_body_size(crypt_version, &password, pro_key.as_ref(), out.len());
        let body_end = head_size + body_size.min(rest);
        aes::ctr_xcrypt(&mut out[head_size..body_end], &mut round_key);

        let table_start = usize::try_from(head.name_table_start)
            .ok()
            .filter(|at| *at <= out.len())
            .ok_or(DxaError::Corrupt {
                what: "name table offset past end of archive",
            })?;
        aes::ctr_xcrypt(&mut out[table_start..], &mut round_key);

        // The table block and the file data use a table primed differently from the one above.
        let mut special = Box::new(keystream::special_key());
        keystream::init_key(
            &mut special,
            crypt_version,
            &password,
            pro_key.as_ref(),
            false,
            key_string,
        );

        Ok((out, head, Some(special)))
    }

    /// How many bytes past the header AES covers.
    ///
    /// `0x400` for Wolf 3.31. For v3.5 and later it is drawn from an xorshift32 stream seeded off
    /// the archive password - including one draw whose result is only used for a comparison.
    fn wolf_body_size(crypt_version: u16, password: &[u8; 15], pro_key: Option<&[u8; 4]>, size: usize) -> usize {
        if !crate::crypt::is_v35(crypt_version) {
            return 0x400;
        }

        let mut seed = if crypt_version >= 1020 {
            let pk = pro_key.copied().unwrap_or([0; 4]);
            u32::from(pk[0]) * u32::from(pk[1])
                + u32::from(password[2]) * u32::from(password[4])
                + u32::from(password[11])
        } else {
            u32::from(password[2]) * u32::from(password[4]) + u32::from(password[12])
        };
        if seed == 0 {
            seed = 1;
        }

        let mut rng = XorShift32::new(seed);
        rng.next();

        if size as u32 >= rng.next() % 500 + 800 {
            rng.next();
        }

        let mut body = size - Generation::V8.head_size();
        let limit = (rng.next() % 500 + 800) as usize;
        if body >= limit {
            body = (rng.next() % 500) as usize + 800;
        }
        body
    }

    /// Read and decompress the name/file/directory block that sits at the end of the archive.
    fn read_header_block(data: &[u8], head: &Head, cipher: &Cipher, archive_key: FileKey) -> Result<Vec<u8>, DxaError> {
        let start = usize::try_from(head.name_table_start)
            .ok()
            .filter(|at| *at <= data.len())
            .ok_or(DxaError::Corrupt {
                what: "name table offset past end of archive",
            })?;

        let file_key: &[u8] = if head.no_key() { &[] } else { archive_key.as_slice() };

        // v1-v4 XOR the block at its own file offset; everything later uses position 0.
        let position = if head.xors_at_file_offset() { start as u64 } else { 0 };

        if head.no_head_press() {
            let len = usize::try_from(head.head_size).map_err(|_| DxaError::Corrupt {
                what: "header block size",
            })?;
            let mut block = data
                .get(start..)
                .and_then(|rest| rest.get(..len))
                .ok_or(DxaError::Truncated {
                    what: "archive header block",
                })?
                .to_vec();
            cipher.apply(&mut block, position, file_key);
            return Ok(block);
        }

        let mut packed = data[start..].to_vec();
        cipher.apply(&mut packed, position, file_key);

        let lz = huffman::decode(&packed)?;
        // Both sizes come from the file, so the cap is what bounds the allocation.
        if head.head_size > MAX_DECODED_SIZE as u64 || lzss::decoded_size(&lz)? as u64 != head.head_size {
            return Err(DxaError::Corrupt {
                what: "header block size",
            });
        }
        lzss::decode(&lz)
    }

    /// Walk the directory tree and flatten it into [`Archive::entries`].
    fn index(&mut self, block: &[u8], key_string: &[u8], archive_key: FileKey) -> Result<(), DxaError> {
        let file_table = usize::try_from(self.head.file_table_start).map_err(|_| DxaError::Corrupt {
            what: "file table offset",
        })?;
        let dir_table = usize::try_from(self.head.dir_table_start).map_err(|_| DxaError::Corrupt {
            what: "directory table offset",
        })?;

        let names = block;
        let files = block.get(file_table..).ok_or(DxaError::Corrupt {
            what: "file table offset past header block",
        })?;
        let dirs = block.get(dir_table..).ok_or(DxaError::Corrupt {
            what: "directory table offset past header block",
        })?;

        let generation = self.head.generation;
        let entry_size = generation.file_head_size(self.head.version);

        let mut stack = vec![(0usize, 0usize, Vec::new())];
        // Each file-table record belongs to one directory, so a corrupt table that points a
        // directory at itself runs out of records.
        let mut budget = files.len() / entry_size;
        let mut path_bytes = 0usize;

        while let Some((dir_at, depth, prefix)) = stack.pop() {
            let dir = Directory::parse(dirs, dir_at, generation)?;
            let base = usize::try_from(dir.file_head_address).map_err(|_| DxaError::Corrupt {
                what: "file head address",
            })?;

            for i in 0..dir.file_head_num {
                budget = budget.checked_sub(1).ok_or(DxaError::Corrupt {
                    what: "directory tree loops",
                })?;

                let at = usize::try_from(i)
                    .ok()
                    .and_then(|i| i.checked_mul(entry_size))
                    .and_then(|offset| base.checked_add(offset))
                    .ok_or(DxaError::Corrupt {
                        what: "file table index",
                    })?;

                let entry = FileHead::parse(files, at, &self.head)?;

                // The older packer gives the root one child head more than it has children and
                // leaves it zeroed. It shares the root's name record at offset 0, which no real
                // file does, so it is padding and not a file.
                if !entry.is_directory() && entry.name_address == 0 {
                    continue;
                }

                let name = Name::parse(
                    names,
                    usize::try_from(entry.name_address).map_err(|_| DxaError::Corrupt { what: "name address" })?,
                )?;
                // Only the padding above goes without a name; a builder would write a nameless
                // file back as that padding, and lose it.
                if name.original.is_empty() {
                    return Err(DxaError::Corrupt {
                        what: "file or directory without a name",
                    });
                }

                let mut path = prefix.clone();
                if !path.is_empty() {
                    path.push(b'/');
                }
                path.extend_from_slice(name.original);
                if path.len() > MAX_PATH {
                    return Err(DxaError::Corrupt { what: "path too long" });
                }
                path_bytes += path.len();
                if path_bytes > MAX_PATH_BYTES {
                    return Err(DxaError::Corrupt {
                        what: "paths too long in total",
                    });
                }

                if entry.is_directory() {
                    if depth >= MAX_DEPTH {
                        return Err(DxaError::Corrupt {
                            what: "directory tree too deep",
                        });
                    }
                    let child = usize::try_from(entry.data_address).map_err(|_| DxaError::Corrupt {
                        what: "directory address",
                    })?;
                    stack.push((child, depth + 1, path));
                    continue;
                }

                // Only v8 keys each file separately; the others reuse the archive key.
                let file_key = if self.head.no_key() {
                    FileKey::NONE
                } else if matches!(generation, Generation::V8) {
                    FileKey::v8(Self::file_key(
                        names, files, dirs, &dir, &entry, key_string, &self.head,
                    )?)
                } else {
                    archive_key
                };

                self.entries.push(Entry {
                    path,
                    size: entry.data_size,
                    head: entry,
                    file_key,
                    record: (dir_at, at),
                });
            }
        }

        Ok(())
    }

    /// Derive one v8 file's XOR key.
    ///
    /// The key string it is built from is the archive key followed by the file's **uppercased**
    /// name and then each ancestor directory's, up to but not including the root.
    fn file_key(
        names: &[u8],
        files: &[u8],
        dirs: &[u8],
        dir: &Directory,
        entry: &FileHead,
        key_string: &[u8],
        head: &Head,
    ) -> Result<[u8; key::KEY_BYTES_V8], DxaError> {
        // DxLib builds this in a 2048-byte buffer whose last 8 bytes it keeps clear.
        const CAPACITY: usize = 2048 - 8;

        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(key_string);

        let name = Name::parse(
            names,
            usize::try_from(entry.name_address).map_err(|_| DxaError::Corrupt { what: "name address" })?,
        )?;
        buf.extend_from_slice(name.upper);

        let mut walk = *dir;
        let mut budget = MAX_DEPTH;
        // Anything past `CAPACITY` is cut off below, so there is no use walking further.
        while !walk.is_root() && buf.len() < CAPACITY {
            budget = budget.checked_sub(1).ok_or(DxaError::Corrupt {
                what: "directory tree loops",
            })?;

            let own = usize::try_from(walk.directory_address).map_err(|_| DxaError::Corrupt {
                what: "directory address",
            })?;
            let dir_head = FileHead::parse(files, own, head)?;
            let name = Name::parse(
                names,
                usize::try_from(dir_head.name_address).map_err(|_| DxaError::Corrupt { what: "name address" })?,
            )?;
            buf.extend_from_slice(name.upper);

            let parent = usize::try_from(walk.parent_directory_address).map_err(|_| DxaError::Corrupt {
                what: "parent directory address",
            })?;
            walk = Directory::parse(dirs, parent, head.generation)?;
        }

        buf.truncate(CAPACITY);
        Ok(key::create_v8(&buf))
    }

    /// Extract one entry.
    ///
    /// # Errors
    ///
    /// [`DxaError::Truncated`] if the entry's data runs past the end of the archive, and
    /// [`DxaError::Corrupt`] if a compressed stream does not decode.
    pub fn read(&self, entry: &Entry) -> Result<Vec<u8>, DxaError> {
        let out = self.read_raw(entry)?;

        // Only v8's extractor knows about the notice; the older generations leave it in.
        if matches!(self.head.generation, Generation::V8) {
            return Ok(strip_anti_unpack(&entry.path, out));
        }
        Ok(out)
    }

    /// Extract one entry exactly as the archive stores it, keeping Wolf's anti-extraction notice.
    ///
    /// [`Archive::read`] drops that notice, which is what a reader wants; a repacker needs the
    /// bytes back unchanged, so [`Archive::rebuild`] uses this instead.
    ///
    /// # Errors
    ///
    /// The same as [`Archive::read`].
    pub fn read_raw(&self, entry: &Entry) -> Result<Vec<u8>, DxaError> {
        let size = usize::try_from(entry.head.data_size).map_err(|_| DxaError::Corrupt { what: "file size" })?;
        if size == 0 {
            return Ok(Vec::new());
        }

        let at = self
            .head
            .data_start
            .checked_add(entry.head.data_address)
            .and_then(|at| usize::try_from(at).ok())
            .ok_or(DxaError::Corrupt {
                what: "file data offset",
            })?;

        let out = if let Some(lz_size) = entry.head.press_data_size {
            let lz_size = usize::try_from(lz_size).map_err(|_| DxaError::Corrupt { what: "LZ size" })?;
            let lz = self.read_maybe_huffman(entry, at, lz_size)?;
            if entry.head.data_size > MAX_LZ_FILE {
                return Err(DxaError::Corrupt {
                    what: "compressed file too large",
                });
            }
            // Checked before decoding, so a stream cannot allocate more than its entry declares.
            if lzss::decoded_size(&lz)? != size {
                return Err(DxaError::Corrupt {
                    what: "file decoded to the wrong length",
                });
            }
            lzss::decode(&lz)?
        } else {
            self.read_maybe_huffman(entry, at, size)?
        };

        if out.len() != size {
            return Err(DxaError::Corrupt {
                what: "file decoded to the wrong length",
            });
        }

        Ok(out)
    }

    /// Read `plain_size` bytes of a file's stream, undoing the Huffman layer if there is one.
    ///
    /// `plain_size` is the LZ stream's length when the file is LZ-compressed, and the file's own
    /// length when it is not.
    fn read_maybe_huffman(&self, entry: &Entry, at: usize, plain_size: usize) -> Result<Vec<u8>, DxaError> {
        // v1-v4 key the XOR off the data's file offset; later versions off the file's own size.
        let position = |extra: u64| {
            if self.head.xors_at_file_offset() {
                (at as u64).wrapping_add(extra)
            } else {
                entry.head.data_size.wrapping_add(extra)
            }
        };
        let file_key = entry.file_key.as_slice();

        let Some(huff_size) = entry.head.huff_press_data_size else {
            let mut buf = self.slice(at, plain_size)?.to_vec();
            self.cipher.apply(&mut buf, position(0), file_key);
            return Ok(buf);
        };

        let huff_size = usize::try_from(huff_size).map_err(|_| DxaError::Corrupt { what: "Huffman size" })?;

        let mut packed = self.slice(at, huff_size)?.to_vec();
        self.cipher.apply(&mut packed, position(0), file_key);

        let decoded = huffman::decode(&packed)?;

        // When only the ends of a file were Huffman-coded, the decoded blob holds those two
        // pieces back to back and the middle is stored raw, right after the coded blob.
        let kb = self.head.huffman_encode_kb;
        let split = usize::from(kb) * 1024;
        if kb == header::HUFFMAN_WHOLE_FILE || plain_size <= split * 2 {
            if decoded.len() != plain_size {
                return Err(DxaError::Corrupt {
                    what: "Huffman stream decoded to the wrong length",
                });
            }
            return Ok(decoded);
        }

        if decoded.len() != split * 2 {
            return Err(DxaError::Corrupt {
                what: "split-Huffman stream decoded to the wrong length",
            });
        }

        // Sliced before the output is allocated, so a size the archive cannot back is refused here.
        let middle = plain_size - split * 2;
        let raw = self.slice(at.saturating_add(huff_size), middle)?;

        let mut out = Vec::with_capacity(plain_size);
        out.extend_from_slice(&decoded[..split]);
        out.extend_from_slice(raw);
        out.extend_from_slice(&decoded[split..]);
        // The middle chunk's keystream continues past the coded blob.
        self.cipher
            .apply(&mut out[split..split + middle], position(huff_size as u64), file_key);

        Ok(out)
    }

    fn slice(&self, at: usize, len: usize) -> Result<&[u8], DxaError> {
        self.data
            .get(at..)
            .and_then(|rest| rest.get(..len))
            .ok_or(DxaError::Truncated { what: "file data" })
    }
}

/// Wrap a finished archive in Wolf's whole-archive layer.
///
/// The exact inverse of [`Archive::decrypt_wolf_archive`], which runs the address descrambling,
/// the keystream and AES in that order; encoding runs them backwards. AES and the keystream are
/// both XOR streams and so commute, but the address fields have to still be readable while the
/// table offsets are being used - which is why descrambling is last here and first there.
///
/// # Errors
///
/// [`DxaError::Truncated`] if the archive is too short to hold the regions the layer covers.
pub(crate) fn encrypt_wolf_archive(out: &mut [u8], head: &Head, key_raw: &[u8]) -> Result<(), DxaError> {
    let crypt_version = head.crypt_version();
    let password = head.reserve;
    let head_size = Generation::V8.head_size();

    if out.len() < head_size {
        return Err(DxaError::Truncated {
            what: "archive to encrypt",
        });
    }

    let pro_key = pro_key(crypt_version, key_raw);

    let mut round_key: RoundKey = aes::round_key();
    aes::init_aes128(
        &mut round_key,
        &password,
        pro_key.as_ref().unwrap_or(&[0; 4]),
        crypt_version,
    );

    let rest = out.len() - head_size;
    if rest < 0x400 {
        return Err(DxaError::Truncated {
            what: "archive body to encrypt",
        });
    }

    let body_size = Archive::wolf_body_size(crypt_version, &password, pro_key.as_ref(), out.len());
    let body_end = head_size + body_size.min(rest);
    aes::ctr_xcrypt(&mut out[head_size..body_end], &mut round_key);

    let table_start = usize::try_from(head.name_table_start)
        .ok()
        .filter(|at| *at <= out.len())
        .ok_or(DxaError::Corrupt {
            what: "name table offset past end of archive",
        })?;
    aes::ctr_xcrypt(&mut out[table_start..], &mut round_key);

    // No Pro key on this pass, as in `decrypt_wolf_archive` and DxLib's encoder.
    let special = body_key(crypt_version, &password, key_raw)?;
    // Mirrors `decrypt_wolf_archive`: DxLib passes `end = size - 64` to `wolfCrypt` on the way in,
    // so encrypting has to stop 64 bytes short of the buffer's true end too, not cover it.
    let end = out.len() - head_size;
    keystream::apply(&special, &mut out[head_size..end], 64, crypt_version);

    keystream::crypt_addresses(&mut out[..head_size], &password, crypt_version);
    Ok(())
}

/// Drop Wolf's anti-extraction notice from the data files that carry it.
fn strip_anti_unpack(path: &[u8], mut data: Vec<u8>) -> Vec<u8> {
    if !data.starts_with(ANTI_UNPACK) {
        return data;
    }

    // The whole file name, not a suffix of it: `SysDataBase.dat` is not `DataBase.dat`.
    let name = path.rsplit(|b| *b == b'/').next().unwrap_or(path);
    let matches = ANTI_UNPACK_FILES.iter().any(|want| name.eq_ignore_ascii_case(want));

    if matches {
        data.drain(..ANTI_UNPACK.len());
    }
    data
}
