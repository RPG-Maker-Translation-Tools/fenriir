//! Pack files with [`Builder::new`] and [`Builder::insert`]. To edit an existing archive,
//! use [`Archive::rebuild`](super::Archive::rebuild) and [`Builder::replace`].
//! [`Builder::finish`] consumes the builder and returns the archive bytes.
//!
//! ```
//! use fenriir::dxa::{Archive, builder::Builder, header::Generation};
//!
//! let mut builder = Builder::new(Generation::V8).key(b"demo");
//! builder.insert(b"Notes/readme.txt", b"Hello".to_vec())?;
//! let bytes = builder.finish()?;
//! let archive = Archive::open(&bytes, b"demo")?;
//! assert_eq!(archive.read(&archive.entries()[0])?, b"Hello");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    dxa::{
        ANTI_UNPACK, Archive, Cipher, Entry, FileKey, MAX_DEPTH, MAX_LZ_FILE, MAX_PATH, encrypt_wolf_archive,
        header::{self, ATTRIBUTE_DIRECTORY, Directory, FileHead, Generation, Head, Name, split_path},
        huffman, key, key_text, lzss, uses_new_crypt,
    },
    error::DxaError,
};
use alloc::{collections::BTreeMap, vec, vec::Vec};

/// Extensions DxLib Huffman-codes even without `always_huffman`, because they compress badly.
const MEDIA_EXTENSIONS: [&[u8]; 14] = [
    b"wav", b"jpg", b"png", b"mpg", b"mp3", b"mp4", b"m4a", b"ogg", b"ogv", b"ops", b"wmv", b"tif", b"tga", b"bmp",
];

/// Extensions the LZ pass skips outright, unless they are also in [`ALWAYS_PRESS_EXTENSIONS`].
const NO_PRESS_EXTENSIONS: [&[u8]; 11] = [
    b"wav", b"jpg", b"png", b"mpg", b"mp3", b"mp4", b"ogg", b"ogv", b"ops", b"wmv", b"jpeg",
];

/// Extensions that are LZ-compressed however badly it goes.
const ALWAYS_PRESS_EXTENSIONS: [&[u8]; 3] = [b"wav", b"tga", b"bmp"];

/// Files at or above this size skip the LZ pass unless their extension always presses.
const LARGE_FILE: u64 = 10 * 1024 * 1024;

/// The LZ pass is abandoned when it saves less than this fraction of the file.
const PRESS_RATIO_LIMIT: f64 = 0.90;

/// How hard to work, and on what.
///
/// [`Options::wolf`] is what Wolf's own packer uses - `EncodeArchiveOneDirectoryWolf` hard-codes
/// every one of these except `press`, which its caller always passes as `true`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Options {
    /// Run the LZ pass over file data, and over the header tables.
    pub press: bool,
    /// Let the match search walk every candidate rather than the first 64. Slower, slightly
    /// smaller, and **not** what Wolf uses.
    pub max_press: bool,
    /// Huffman-code every file, not just the media extensions.
    pub always_huffman: bool,
    /// Kilobytes of each end to Huffman-code. `0` disables Huffman; `0xFF` codes whole files.
    pub huffman_encode_kb: u8,
    /// Write the archive without any XOR key layer.
    pub no_key: bool,
}

impl Options {
    /// Wolf's own settings: LZ on, Huffman on every file, 12 KB at each end, keyed.
    #[must_use]
    pub const fn wolf() -> Self {
        Self {
            press: true,
            max_press: false,
            always_huffman: true,
            huffman_encode_kb: 0x0C,
            no_key: false,
        }
    }
}

impl Default for Options {
    fn default() -> Self {
        Self::wolf()
    }
}

/// A file waiting to be packed.
#[derive(Clone, Debug)]
pub struct File {
    /// The name within its directory, as raw bytes in the archive's code page.
    pub name: Vec<u8>,
    /// Win32 attributes, carried through so a rebuild matches.
    pub attributes: u64,
    /// Creation, last-access and last-write `FILETIME`s.
    pub time: [u64; 3],
    /// The file's contents, uncompressed and unencrypted.
    pub data: Vec<u8>,
}

/// A directory waiting to be packed, with its children in the order they will be written.
#[derive(Clone, Debug, Default)]
pub struct Dir {
    /// The name within its parent. Empty for the archive root.
    pub name: Vec<u8>,
    /// Win32 attributes.
    pub attributes: u64,
    /// Creation, last-access and last-write `FILETIME`s.
    pub time: [u64; 3],
    /// Children, in table order.
    pub children: Vec<Node>,
}

/// One entry in a directory: another directory, or a file.
#[derive(Clone, Debug)]
pub enum Node {
    /// A subdirectory.
    Dir(Dir),
    /// A file.
    File(File),
}

impl Node {
    fn name(&self) -> &[u8] {
        match self {
            Self::Dir(d) => &d.name,
            Self::File(f) => &f.name,
        }
    }

    /// Set the Win32 attributes and the creation, last-access and last-write `FILETIME`s.
    pub const fn set_meta(&mut self, attributes: u64, time: [u64; 3]) {
        match self {
            Self::Dir(d) => (d.attributes, d.time) = (attributes, time),
            Self::File(f) => (f.attributes, f.time) = (attributes, time),
        }
    }
}

impl File {
    /// Replace the contents, keeping Wolf's anti-extraction notice if the file carried one.
    ///
    /// `Archive::read` drops the notice, so data that came from there is 62 bytes shorter than
    /// what the archive held. Without it, the file the game reads is not the file it wrote.
    fn set_data(&mut self, data: Vec<u8>) {
        if self.data.starts_with(ANTI_UNPACK) && !data.starts_with(ANTI_UNPACK) {
            self.data.truncate(ANTI_UNPACK.len());
            self.data.extend_from_slice(&data);
        } else {
            self.data = data;
        }
    }
}

/// An archive being assembled.
#[allow(clippy::type_complexity)]
pub struct Builder {
    generation: Generation,
    version: u16,
    char_code_format: u32,
    crypt_version: u16,
    reserve: [u8; 15],
    key_string: Vec<u8>,
    options: Options,
    /// Per-directory child index: uppercased directory path -> (children len, uppercased name -> index).
    dir_index: BTreeMap<Vec<u8>, (usize, BTreeMap<Vec<u8>, usize>)>,
    /// Files handed out by [`Builder::node_mut`], which may have been renamed: directory key -> (child slot, its
    /// uppercased name when handed out). Settled against the index the next time that directory is searched.
    renamed: BTreeMap<Vec<u8>, Vec<(usize, Vec<u8>)>>,
    /// The archive root. Its own name is always empty. Rename through [`Builder::node_mut`] or
    /// replace the tree with [`Builder::set_root`]: [`Builder::insert`] does not see a name changed
    /// here directly.
    pub root: Dir,
}

impl Builder {
    /// An empty archive of the given generation.
    #[must_use]
    pub fn new(generation: Generation) -> Self {
        Self {
            generation,
            version: match generation {
                Generation::V5 => header::VERSION_V5,
                Generation::V6 => header::VERSION_V6,
                Generation::V8 => header::VERSION_V8,
            },
            // 932, the Shift-JIS code page DxLib hard-codes.
            char_code_format: 0x3A4,
            crypt_version: 0,
            reserve: [0; 15],
            key_string: Vec::new(),
            options: Options::wolf(),
            dir_index: BTreeMap::new(),
            renamed: BTreeMap::new(),
            root: Dir::default(),
        }
    }

    /// Set the archive key. Taken the same way [`Archive::open`](super::Archive::open) takes it:
    /// the key string proper ends at the first NUL and at 63 bytes, and a Pro key's bytes past
    /// that NUL are kept for the ciphers that read them.
    #[must_use]
    pub fn key(mut self, key_string: &[u8]) -> Self {
        self.key_string = key_string.to_vec();
        self
    }

    /// Set Wolf's crypt version, which goes in the high half of the header flags.
    #[must_use]
    pub const fn crypt_version(mut self, version: u16) -> Self {
        self.crypt_version = version;
        self
    }

    /// Set the compression options.
    #[must_use]
    pub const fn options(mut self, options: Options) -> Self {
        self.options = options;
        self
    }

    /// The options in force.
    #[must_use]
    pub const fn encode_options(&self) -> Options {
        self.options
    }

    /// Replace the archive root tree and drop the cached child index.
    pub fn set_root(&mut self, root: Dir) {
        self.root = root;
        self.dir_index.clear();
        self.renamed.clear();
    }

    /// Put `data` at `path`, creating directories along the way.
    ///
    /// `path` is `/`- or `\`-separated raw bytes in the archive's code page - see
    /// [`split_path`]. Names match ignoring ASCII case, as the game looks them up. An existing file
    /// at that path is replaced as [`Builder::replace`] does it, and keeps its name.
    ///
    /// # Errors
    ///
    /// [`DxaError::Invalid`] when the path is empty, too long or too deep, holds a NUL, runs through
    /// a file, or names a directory. Nothing is changed then.
    pub fn insert(&mut self, path: &[u8], data: Vec<u8>) -> Result<(), DxaError> {
        // Names are stored NUL-terminated, so the file would be packed under a shorter one, and v8
        // could not decrypt it, since its key comes from the name.
        if path.contains(&0) {
            return Err(DxaError::Invalid { what: "NUL in path" });
        }
        let parts = split_path(path, self.char_code_format);
        let Some((name, dirs)) = parts.split_last() else {
            return Err(DxaError::Invalid { what: "empty path" });
        };
        if dirs.len() > MAX_DEPTH {
            return Err(DxaError::Invalid { what: "path too deep" });
        }
        // The parts and the separators between them, which `Archive::open` limits.
        if parts.iter().map(|part| part.len() + 1).sum::<usize>() > MAX_PATH + 1 {
            return Err(DxaError::Invalid { what: "path too long" });
        }

        let mut here = &mut self.root;
        let mut dir_key = Vec::new();
        for part in dirs {
            let part_upper: Vec<u8> = header::uppercased(part).collect();
            let at = find_child_indexed(
                &mut self.dir_index,
                &mut self.renamed,
                &dir_key,
                &here.children,
                &part_upper,
                part,
            );
            let at = if let Some(at) = at {
                at
            } else {
                let at = here.children.len();
                here.children.push(Node::Dir(Dir {
                    name: (*part).to_vec(),
                    attributes: ATTRIBUTE_DIRECTORY,
                    time: [0; 3],
                    children: Vec::new(),
                }));
                record_child(
                    &mut self.dir_index,
                    &dir_key,
                    part_upper.clone(),
                    at,
                    here.children.len(),
                );
                at
            };
            match &mut here.children[at] {
                Node::Dir(d) => here = d,
                // A directory created above is empty, so this is reached before anything is added.
                Node::File(_) => {
                    return Err(DxaError::Invalid {
                        what: "path runs through a file",
                    });
                }
            }
            if !dir_key.is_empty() {
                dir_key.push(0);
            }
            dir_key.extend_from_slice(&part_upper);
        }

        let name_upper: Vec<u8> = header::uppercased(name).collect();
        if let Some(at) = find_child_indexed(
            &mut self.dir_index,
            &mut self.renamed,
            &dir_key,
            &here.children,
            &name_upper,
            name,
        ) {
            match &mut here.children[at] {
                Node::File(file) => file.set_data(data),
                Node::Dir(_) => {
                    return Err(DxaError::Invalid {
                        what: "path names a directory",
                    });
                }
            }
        } else {
            let at = here.children.len();
            here.children.push(Node::File(File {
                name: (*name).to_vec(),
                attributes: 0,
                time: [0; 3],
                data,
            }));
            record_child(&mut self.dir_index, &dir_key, name_upper, at, here.children.len());
        }
        Ok(())
    }

    /// The file or directory at `path`, split as [`Builder::insert`] splits it.
    pub fn node_mut(&mut self, path: &[u8]) -> Option<&mut Node> {
        self.find_mut(path, true)
    }

    /// Look `path` up through the same name index `insert` uses. With `renaming`, the caller may rename the node,
    /// which the cached names would not see. A directory's name is part of its children's keys, so it drops the
    /// whole index; a file is noted and settled by the next search of its directory, which keeps a loop of
    /// `insert` and `node_mut` linear.
    fn find_mut(&mut self, path: &[u8], renaming: bool) -> Option<&mut Node> {
        let parts = split_path(path, self.char_code_format);
        let (name, dirs) = parts.split_last()?;

        let mut here = &mut self.root;
        let mut dir_key = Vec::new();
        for part in dirs {
            let part_upper: Vec<u8> = header::uppercased(part).collect();
            let at = find_child_indexed(
                &mut self.dir_index,
                &mut self.renamed,
                &dir_key,
                &here.children,
                &part_upper,
                part,
            )?;
            match &mut here.children[at] {
                Node::Dir(dir) => here = dir,
                Node::File(_) => return None,
            }
            if !dir_key.is_empty() {
                dir_key.push(0);
            }
            dir_key.extend_from_slice(&part_upper);
        }

        let name_upper: Vec<u8> = header::uppercased(name).collect();
        let at = find_child_indexed(
            &mut self.dir_index,
            &mut self.renamed,
            &dir_key,
            &here.children,
            &name_upper,
            name,
        )?;
        if renaming {
            if matches!(here.children[at], Node::Dir(_)) {
                self.dir_index.clear();
                self.renamed.clear();
            } else {
                self.renamed.entry(dir_key).or_default().push((at, name_upper));
            }
        }
        here.children.get_mut(at)
    }

    /// Replace the contents of an existing file, keeping everything else about it.
    ///
    /// Returns whether the path was found.
    pub fn replace(&mut self, path: &[u8], data: Vec<u8>) -> bool {
        match self.find_mut(path, false) {
            Some(Node::File(file)) => {
                file.set_data(data);
                true
            }
            _ => false,
        }
    }

    /// Lay the whole archive out and return its bytes.
    ///
    /// # Errors
    ///
    /// [`DxaError::Invalid`] for a crypt version on an archive older than v7, or an archive too
    /// large for its generation's 32-bit offsets; [`DxaError::Undecryptable`] for a crypt version
    /// that needs a key and has none; and [`DxaError::Truncated`] when the archive is too small for
    /// the Wolf layer its crypt version asks for.
    pub fn finish(self) -> Result<Vec<u8>, DxaError> {
        // Only v7/v8 headers have a field to declare a crypt version in.
        if self.crypt_version != 0 && !matches!(self.generation, Generation::V8) {
            return Err(DxaError::Invalid {
                what: "a crypt version needs a v8 archive",
            });
        }
        Writer::new(self)?.run()
    }
}

/// The running state of one `finish`: the three tables, the data stream, and the sizes DxLib
/// tracks in its `SIZESAVE`.
struct Writer {
    builder: Builder,
    /// The cipher file data is written through - plain XOR, or one of Wolf's own.
    cipher: Cipher,
    names: Vec<u8>,
    files: Vec<u8>,
    dirs: Vec<u8>,
    /// The finished archive as far as it goes: the header's room, left blank until the end, and
    /// then the file data. The tables are appended last, so nothing is copied to assemble it.
    data: Vec<u8>,
    /// Uppercased ancestor names, innermost first, for the v8 per-file key.
    ancestors: Vec<Vec<u8>>,
    /// The LZ match finder, whose tables are kept from file to file.
    lzss: lzss::Encoder,
}

impl Writer {
    fn new(mut builder: Builder) -> Result<Self, DxaError> {
        // Only v8 has the flag. Older readers expect the XOR whatever was asked.
        builder.options.no_key &= matches!(builder.generation, Generation::V8);
        let cipher = Cipher::for_crypt(builder.crypt_version, &builder.key_string, &builder.reserve)?;
        let head_size = builder.generation.write_head_size(builder.version);
        Ok(Self {
            builder,
            cipher,
            names: Vec::new(),
            files: Vec::new(),
            data: vec![0; head_size],
            dirs: Vec::new(),
            ancestors: Vec::new(),
            lzss: lzss::Encoder::new(),
        })
    }

    const fn generation(&self) -> Generation {
        self.builder.generation
    }

    const fn head_size(&self) -> usize {
        self.generation().write_head_size(self.builder.version)
    }

    const fn file_head_size(&self) -> usize {
        self.generation().file_head_size(self.builder.version)
    }

    /// The archive-wide key: seven CRC-derived bytes in v8, twelve mangled ones before that.
    fn archive_key(&self) -> FileKey {
        if self.builder.options.no_key {
            return FileKey::NONE;
        }
        match self.generation() {
            Generation::V8 => FileKey::v8(key::create_v8(key_text(&self.builder.key_string))),
            _ => FileKey::v5(key::create_v5(key_text(&self.builder.key_string))),
        }
    }

    fn run(mut self) -> Result<Vec<u8>, DxaError> {
        let generation = self.generation();
        let entry_size = self.file_head_size();

        // The root's own file-table entry, then its directory record. Both are laid down before
        // anything is visited, so children can address them.
        let root = core::mem::take(&mut self.builder.root);

        let root_head = FileHead {
            name_address: 0,
            attributes: ATTRIBUTE_DIRECTORY,
            data_address: 0,
            data_size: 0,
            time: root.time,
            press_data_size: None,
            // The root's entry is the one place DxLib zeroes a whole `DARC_FILEHEAD` and then
            // sets only some of it: `PressDataSize` is filled in with the "absent" marker, and
            // `HuffPressDataSize` is left at the zero the memset put there. Every directory that
            // goes through `DirectoryEncode` gets the marker in both.
            huff_press_data_size: Some(0),
        };
        header::write_name(&mut self.names, &[], &[]);
        self.files
            .extend_from_slice(&root_head.write(generation, self.builder.version));

        let root_dir = Directory::new(
            generation,
            0,
            generation.none(),
            root.children.len() as u64,
            self.files.len() as u64,
        );
        self.dirs.extend_from_slice(&root_dir.write(generation));

        self.files
            .resize(self.files.len() + entry_size * root.children.len(), 0);

        // The tree is consumed, so each file's contents are freed as soon as they are written and
        // the decoded copy shrinks while the archive grows.
        for (i, child) in root.children.into_iter().enumerate() {
            self.emit(child, &root_dir, 0, i, 1)?;
        }

        self.assemble()
    }

    /// Write one child of `parent`, which occupies slot `slot` of the parent's file-table block.
    /// `parent_at` is where the parent's record sits in the directory table.
    /// `depth` is how many directories deep the child sits, the root's own children being 1.
    fn emit(
        &mut self,
        node: Node,
        parent: &Directory,
        parent_at: u64,
        slot: usize,
        depth: usize,
    ) -> Result<(), DxaError> {
        // [`Builder::set_root`] takes a tree [`Builder::insert`] never checked.
        let name = node.name();
        if name.contains(&0) {
            return Err(DxaError::Invalid { what: "NUL in name" });
        }
        if self.ancestors.iter().map(|part| part.len() + 1).sum::<usize>() + name.len() > MAX_PATH {
            return Err(DxaError::Invalid { what: "path too long" });
        }

        match node {
            Node::Dir(dir) => self.emit_dir(dir, parent, parent_at, slot, depth),
            Node::File(file) => {
                self.emit_file(&file, parent, slot);
                Ok(())
            }
        }
    }

    fn emit_dir(
        &mut self,
        dir: Dir,
        parent: &Directory,
        parent_at: u64,
        slot: usize,
        depth: usize,
    ) -> Result<(), DxaError> {
        // `Builder::root` is public, so the tree may be deeper than `insert` would have built it -
        // and deeper than `Archive::open` reads, which also bounds this recursion.
        if depth > MAX_DEPTH {
            return Err(DxaError::Invalid {
                what: "directories nested too deep",
            });
        }

        if dir.name.is_empty() {
            return Err(DxaError::Invalid {
                what: "directory without a name",
            });
        }

        let generation = self.generation();
        let entry_size = self.file_head_size();

        let record_at = self.dirs.len() as u64;
        let head = FileHead {
            name_address: self.names.len() as u64,
            attributes: dir.attributes,
            time: dir.time,
            // A directory's "data address" is where its record lands in the directory table.
            data_address: record_at,
            data_size: 0,
            press_data_size: None,
            huff_press_data_size: None,
        };

        let upper = header::uppercase_name(&dir.name);
        header::write_name(&mut self.names, &dir.name, &upper);

        let own_head_at = parent.file_head_address as usize + slot * entry_size;
        let bytes = head.write(generation, self.builder.version);
        self.files[own_head_at..own_head_at + entry_size].copy_from_slice(&bytes);

        let dir_record = Directory::new(
            generation,
            own_head_at as u64,
            parent_at,
            dir.children.len() as u64,
            self.files.len() as u64,
        );
        self.dirs.extend_from_slice(&dir_record.write(generation));

        self.files.resize(self.files.len() + entry_size * dir.children.len(), 0);

        if dir.children.is_empty() {
            return Ok(());
        }

        self.ancestors.push(upper);
        for (i, child) in dir.children.into_iter().enumerate() {
            self.emit(child, &dir_record, record_at, i, depth + 1)?;
        }
        self.ancestors.pop();

        Ok(())
    }

    fn emit_file(&mut self, file: &File, parent: &Directory, slot: usize) {
        let generation = self.generation();
        let entry_size = self.file_head_size();

        // An empty name is the older packer's spare head: zeroed, sharing the root's name record,
        // and marked as stored with no compression rather than the usual "absent".
        if file.name.is_empty() {
            let head = FileHead {
                name_address: 0,
                attributes: file.attributes,
                time: file.time,
                data_address: 0,
                data_size: 0,
                press_data_size: Some(0),
                huff_press_data_size: Some(0),
            };
            let at = parent.file_head_address as usize + slot * entry_size;
            self.files[at..at + entry_size].copy_from_slice(&head.write(generation, self.builder.version));
            return;
        }

        // `File::data` is already what goes on disk, notice and all - see `Builder::replace`.
        let data = &file.data;

        let mut head = FileHead {
            name_address: self.names.len() as u64,
            attributes: file.attributes,
            time: file.time,
            data_address: (self.data.len() - self.head_size()) as u64,
            data_size: data.len() as u64,
            press_data_size: None,
            huff_press_data_size: None,
        };

        let upper = header::uppercase_name(&file.name);
        header::write_name(&mut self.names, &file.name, &upper);

        let file_key = self.file_key(&upper);

        if !data.is_empty() {
            self.write_data(&file.name, data, &mut head, &file_key);
        }

        let at = parent.file_head_address as usize + slot * entry_size;
        let bytes = head.write(generation, self.builder.version);
        self.files[at..at + entry_size].copy_from_slice(&bytes);
    }

    /// The key this file's data is XORed with.
    ///
    /// v8 derives one per file, from the archive key followed by the file's uppercased name and
    /// then each ancestor directory's, innermost first. Everything older reuses the archive key.
    fn file_key(&self, upper: &[u8]) -> FileKey {
        // DxLib builds this in a 2048-byte buffer whose last 8 bytes it keeps clear.
        const CAPACITY: usize = 2048 - 8;

        if self.builder.options.no_key {
            return FileKey::NONE;
        }
        if !matches!(self.generation(), Generation::V8) {
            return self.archive_key();
        }

        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(key_text(&self.builder.key_string));
        buf.extend_from_slice(upper);
        for ancestor in self.ancestors.iter().rev() {
            buf.extend_from_slice(ancestor);
        }
        buf.truncate(CAPACITY);

        FileKey::v8(key::create_v8(&buf))
    }

    /// Compress, Huffman-code and append one file's data, filling in the size fields as it goes.
    #[allow(clippy::cast_precision_loss)]
    fn write_data(&mut self, name: &[u8], data: &[u8], head: &mut FileHead, file_key: &FileKey) {
        let options = self.builder.options;
        let extension = extension_of(name);

        // Forcing compression on media extensions regardless of ratio is a v8-only behavior: a
        // real v6 archive stores its `.wav`s uncompressed rather than pressed-however-badly, so
        // applying this to older generations makes a "faithful" rebuild press files DxLib itself
        // never would - smaller, valid, but not the bytes on disk.
        let always_press = matches!(self.generation(), Generation::V8)
            && matches!(extension, Some(e) if in_list(e, &ALWAYS_PRESS_EXTENSIONS));
        let huffman = options.huffman_encode_kb != 0
            && matches!(self.generation(), Generation::V8)
            && (options.always_huffman || matches!(extension, Some(e) if in_list(e, &MEDIA_EXTENSIONS)));

        let size = data.len() as u64;
        // DXA v1's 40-byte file header has no `press_data_size` field, so v1 entries stay uncompressed.
        let may_press = options.press
            && self.builder.version >= 2
            && size <= MAX_LZ_FILE
            && (always_press || size < LARGE_FILE)
            && (always_press || !matches!(extension, Some(e) if in_list(e, &NO_PRESS_EXTENSIONS)));

        if may_press {
            let pressed = self.lzss.encode(data, options.max_press);
            // DxLib compares in `f64`; at these sizes the conversion is exact either way, but
            // matching the comparison it actually makes is the point.
            let ratio = pressed.len() as f64 / size as f64;

            if always_press || ratio <= PRESS_RATIO_LIMIT {
                head.press_data_size = Some(pressed.len() as u64);
                self.write_body(&pressed, huffman, head, file_key);
                return;
            }
        }

        if options.press && huffman {
            self.write_body(data, true, head, file_key);
            return;
        }

        // Plain copy, padded up to a multiple of four.
        self.append(data, round_up_4(data.len()), head.data_size, file_key);
    }

    /// Write the stream that ends up on disk - Huffman-coded whole, coded at both ends, or plain.
    ///
    /// `stream` is the LZ output when the file was compressed, and the file itself when it was
    /// not; either way the split points and the key positions are measured against it.
    fn write_body(&mut self, stream: &[u8], huffman: bool, head: &mut FileHead, file_key: &FileKey) {
        if !huffman {
            self.append(stream, round_up_4(stream.len()), head.data_size, file_key);
            return;
        }

        let kb = self.builder.options.huffman_encode_kb;
        let split = usize::from(kb) * 1024;

        if kb == header::HUFFMAN_WHOLE_FILE || stream.len() <= split * 2 {
            let coded = huffman::encode(stream);
            head.huff_press_data_size = Some(coded.len() as u64);

            self.append(&coded, round_up_4(coded.len()), head.data_size, file_key);
            return;
        }

        // Only the two ends are coded; they go out as one blob, and the middle follows raw with
        // its keystream continuing from where the blob left off.
        let mut ends = Vec::with_capacity(split * 2);
        ends.extend_from_slice(&stream[..split]);
        ends.extend_from_slice(&stream[stream.len() - split..]);

        let coded = huffman::encode(&ends);
        head.huff_press_data_size = Some(coded.len() as u64);

        self.append(&coded, coded.len(), head.data_size, file_key);

        let total = round_up_4(coded.len() + stream.len() - split * 2);
        let middle_len = total - coded.len();
        let available = (stream.len() - split).min(middle_len);

        self.append(
            &stream[split..split + available],
            middle_len,
            head.data_size + coded.len() as u64,
            file_key,
        );
    }

    /// Append one run of file data, zero-padded to `len` bytes, and encrypt it where it lands.
    fn append(&mut self, bytes: &[u8], len: usize, position: u64, file_key: &FileKey) {
        let position = self.stream_position(position);
        let start = self.data.len();
        self.data.reserve(len);
        self.data.extend_from_slice(bytes);
        self.data.resize(start + len, 0);
        self.cipher
            .apply(&mut self.data[start..], position, file_key.as_slice());
    }

    /// v1-v4 key the XOR off the data's offset in the file; later versions off the file's size.
    const fn stream_position(&self, from_size: u64) -> u64 {
        if self.builder.version < 5 {
            self.data.len() as u64
        } else {
            from_size
        }
    }

    /// Glue the tables on, patch the header, and apply the whole-archive layer.
    fn assemble(self) -> Result<Vec<u8>, DxaError> {
        let generation = self.generation();
        let head_size = generation.write_head_size(self.builder.version);
        let options = self.builder.options;
        let archive_key = self.archive_key();

        let name_size = self.names.len();
        let file_size = self.files.len();
        let dir_size = self.dirs.len();

        let mut block = Vec::with_capacity(name_size + file_size + dir_size);
        block.extend_from_slice(&self.names);
        block.extend_from_slice(&self.files);
        block.extend_from_slice(&self.dirs);

        // Only v7/v8 ever compress the header block; the older generations always store it flat,
        // which is why their `no_head_press` is unconditionally true.
        let mut table = if options.press && matches!(generation, Generation::V8) {
            huffman::encode(&lzss::encode(&block, false))
        } else {
            block
        };

        let table_position = if self.builder.version < 5 {
            self.data.len() as u64
        } else {
            0
        };
        let file_key: &[u8] = if options.no_key { &[] } else { archive_key.as_slice() };
        self.cipher.apply(&mut table, table_position, file_key);

        let mut flags = u32::from(self.builder.crypt_version) << 16;
        if options.no_key {
            flags |= header::FLAG_NO_KEY;
        }
        if !options.press {
            flags |= header::FLAG_NO_HEAD_PRESS;
        }
        // Nothing before v8 has a flags field at all.
        if !matches!(generation, Generation::V8) {
            flags = 0;
        }

        if !generation.is_wide() && u32::try_from(self.data.len() + table.len()).is_err() {
            return Err(DxaError::Invalid {
                what: "archive too large for 32-bit offsets",
            });
        }

        let head = Head {
            version: self.builder.version,
            generation,
            head_size: (name_size + file_size + dir_size) as u64,
            data_start: head_size as u64,
            name_table_start: self.data.len() as u64,
            file_table_start: name_size as u64,
            dir_table_start: (name_size + file_size) as u64,
            char_code_format: self.builder.char_code_format,
            flags,
            huffman_encode_kb: options.huffman_encode_kb,
            reserve: self.builder.reserve,
        };

        let mut out = self.data;
        out[..head_size].copy_from_slice(&head.write());
        out.extend_from_slice(&table);

        // v7/v8 leave the final header in the clear; everything older XORs it at position 0.
        if !matches!(generation, Generation::V8) {
            Cipher::Xor.apply(&mut out[..head_size], 0, file_key);
        }

        // Wolf 3.31 and later wrap the whole finished archive in one more layer.
        if uses_new_crypt(self.builder.crypt_version) {
            encrypt_wolf_archive(&mut out, &head, &self.builder.key_string)?;
        }

        Ok(out)
    }
}

/// Whether two names are one file to the game, which compares their uppercased forms.
fn same_name(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && header::uppercased(a).eq(header::uppercased(b))
}

#[allow(clippy::type_complexity)]
fn find_child_indexed(
    index: &mut BTreeMap<Vec<u8>, (usize, BTreeMap<Vec<u8>, usize>)>,
    renamed: &mut BTreeMap<Vec<u8>, Vec<(usize, Vec<u8>)>>,
    dir_key: &[u8],
    children: &[Node],
    name_upper: &[u8],
    raw_name: &[u8],
) -> Option<usize> {
    let entry = index.entry(dir_key.to_vec()).or_insert_with(|| (0, BTreeMap::new()));
    if entry.0 != children.len() {
        rebuild_dir_index(entry, children);
        renamed.remove(dir_key);
    }
    for (at, old) in renamed.remove(dir_key).into_iter().flatten() {
        if entry.1.get(&old) == Some(&at) {
            entry.1.remove(&old);
        }
        if let Some(child) = children.get(at) {
            entry.1.entry(header::uppercased(child.name()).collect()).or_insert(at);
        }
    }
    if let Some(&at) = entry.1.get(name_upper) {
        if children.get(at).is_some_and(|c| same_name(c.name(), raw_name)) {
            return Some(at);
        }
        rebuild_dir_index(entry, children);
        return entry.1.get(name_upper).copied();
    }
    None
}

fn rebuild_dir_index(entry: &mut (usize, BTreeMap<Vec<u8>, usize>), children: &[Node]) {
    entry.1.clear();
    for (at, child) in children.iter().enumerate() {
        entry.1.entry(header::uppercased(child.name()).collect()).or_insert(at);
    }
    entry.0 = children.len();
}

#[allow(clippy::type_complexity)]
fn record_child(
    index: &mut BTreeMap<Vec<u8>, (usize, BTreeMap<Vec<u8>, usize>)>,
    dir_key: &[u8],
    name_upper: Vec<u8>,
    at: usize,
    new_len: usize,
) {
    if let Some(entry) = index.get_mut(dir_key) {
        entry.1.insert(name_upper, at);
        entry.0 = new_len;
    }
}

/// The last three bytes of a name, as DxLib's extension test uses them.
///
/// It only looks at names longer than four bytes, and only ever at three characters - so `.jpeg`
/// is matched by testing one byte earlier, which [`in_list`] handles.
fn extension_of(name: &[u8]) -> Option<&[u8]> {
    (name.len() > 4).then(|| &name[name.len() - 4..])
}

/// Whether `tail` - the last four bytes of a name - ends with any of `list`, case-insensitively.
fn in_list(tail: &[u8], list: &[&[u8]]) -> bool {
    list.iter().any(|want| {
        tail.len()
            .checked_sub(want.len())
            .and_then(|at| tail.get(at..))
            .is_some_and(|part| part.iter().zip(*want).all(|(a, b)| a.to_ascii_lowercase() == *b))
    })
}

const fn round_up_4(len: usize) -> usize {
    len.div_ceil(4) * 4
}

impl Archive<'_> {
    /// Take this archive apart into a [`Builder`] that rebuilds it.
    ///
    /// With nothing changed, `builder.finish()` returns the bytes the archive was opened from -
    /// the same tables in the same order, the same padding, the same compression decisions.
    ///
    /// Every file is read out here, so the archive and the bytes it borrows are no longer needed
    /// afterwards: dropping them before [`Builder::finish`] lowers the peak by the archive's size.
    ///
    /// # Errors
    ///
    /// [`DxaError::Corrupt`] if the archive's tables do not hang together, and
    /// [`DxaError::Truncated`] if an entry's data runs past the end.
    pub fn rebuild(&self) -> Result<Builder, DxaError> {
        let mut builder = Builder::new(self.head.generation);
        builder.version = self.head.version;
        builder.char_code_format = self.head.char_code_format;
        builder.crypt_version = self.head.crypt_version();
        builder.reserve = self.head.reserve;
        builder.key_string.clone_from(&self.key_string);
        builder.options = self.encode_options();
        // Entries by where their record sits, which the walk below arrives at the same way.
        let entries = self.entries.iter().map(|entry| (entry.record, entry)).collect();
        builder.root = self.rebuild_dir(&entries, 0, Vec::new(), ATTRIBUTE_DIRECTORY, [0; 3])?;
        Ok(builder)
    }

    /// Work out the settings this archive was packed with.
    ///
    /// `press`, `huffman_encode_kb` and `no_key` are recorded in the header. `always_huffman` is
    /// not, so it is inferred: a file with no media extension that still carries a Huffman size
    /// can only have got one that way. `max_press` is not recorded either and cannot be inferred
    /// at all - it changes how hard the matcher searches, not what the format says - so it takes
    /// Wolf's setting, which is off.
    fn encode_options(&self) -> Options {
        let always_huffman = self.entries.iter().any(|entry| {
            let name = entry.path.rsplit(|b| *b == b'/').next().unwrap_or(&entry.path);
            entry.head.huff_press_data_size.is_some()
                && !matches!(extension_of(name), Some(e) if in_list(e, &MEDIA_EXTENSIONS))
        });

        // v8 records whether the header block was compressed, and that is exactly the `Press`
        // flag. Older generations never compress it, so the only trace `Press` leaves is that
        // some file came out LZ-compressed.
        let press = if matches!(self.head.generation, Generation::V8) {
            !self.head.no_head_press()
        } else {
            self.entries.iter().any(|e| e.head.press_data_size.is_some())
        };

        Options {
            press,
            max_press: false,
            always_huffman,
            huffman_encode_kb: self.head.huffman_encode_kb,
            no_key: self.head.no_key(),
        }
    }

    /// Rebuild one directory's subtree from the archive's own tables, in table order.
    ///
    /// This walks the tree [`Archive::open`] already walked, so it neither loops nor nests deeper
    /// than [`MAX_DEPTH`].
    ///
    /// `name`, `attributes` and `time` come from the record that led here, as the paths
    /// [`Archive::open`] gives do: the directory's own back-pointer can name some other record.
    fn rebuild_dir(
        &self,
        entries: &BTreeMap<(usize, usize), &Entry>,
        dir_at: usize,
        name: Vec<u8>,
        attributes: u64,
        time: [u64; 3],
    ) -> Result<Dir, DxaError> {
        let generation = self.head.generation;
        let entry_size = generation.file_head_size(self.head.version);

        let file_table = usize::try_from(self.head.file_table_start).map_err(|_| DxaError::Corrupt {
            what: "file table offset",
        })?;
        let dir_table = usize::try_from(self.head.dir_table_start).map_err(|_| DxaError::Corrupt {
            what: "directory table offset",
        })?;

        let block = &self.block;
        let names = block.as_slice();
        let files = block.get(file_table..).ok_or(DxaError::Corrupt {
            what: "file table offset past header block",
        })?;
        let dirs = block.get(dir_table..).ok_or(DxaError::Corrupt {
            what: "directory table offset past header block",
        })?;

        let dir = Directory::parse(dirs, dir_at, generation)?;

        let base = usize::try_from(dir.file_head_address).map_err(|_| DxaError::Corrupt {
            what: "file head address",
        })?;

        let mut children = Vec::with_capacity(dir.file_head_num as usize);
        for i in 0..dir.file_head_num {
            let at = base
                + usize::try_from(i)
                    .ok()
                    .and_then(|i| i.checked_mul(entry_size))
                    .ok_or(DxaError::Corrupt {
                        what: "file table index",
                    })?;

            let head = FileHead::parse(files, at, &self.head)?;

            if head.is_directory() {
                let child = usize::try_from(head.data_address).map_err(|_| DxaError::Corrupt {
                    what: "directory address",
                })?;
                let name = Name::parse(
                    names,
                    usize::try_from(head.name_address).map_err(|_| DxaError::Corrupt { what: "name address" })?,
                )?;
                children.push(Node::Dir(self.rebuild_dir(
                    entries,
                    child,
                    name.original.to_vec(),
                    head.attributes,
                    head.time,
                )?));
                continue;
            }

            // The older packer's zeroed spare head (see `Archive::index`): carried as an
            // empty-named file, which `emit_file` writes back as that same head.
            if head.name_address == 0 {
                children.push(Node::File(File {
                    name: Vec::new(),
                    attributes: head.attributes,
                    time: head.time,
                    data: Vec::new(),
                }));
                continue;
            }

            let name = Name::parse(
                names,
                usize::try_from(head.name_address).map_err(|_| DxaError::Corrupt { what: "name address" })?,
            )?;

            let entry = entries.get(&(dir_at, at)).ok_or(DxaError::Corrupt {
                what: "file table entry missing from the index",
            })?;

            children.push(Node::File(File {
                name: name.original.to_vec(),
                attributes: head.attributes,
                time: head.time,
                data: self.read_raw(entry)?,
            }));
        }

        Ok(Dir {
            name,
            attributes,
            time,
            children,
        })
    }
}

/// A file waiting to be packed, as an [`Entry`] would describe it.
impl Entry {
    /// The compression the archive recorded for this entry: LZ size, then Huffman size.
    #[must_use]
    pub const fn compressed_sizes(&self) -> (Option<u64>, Option<u64>) {
        (self.head.press_data_size, self.head.huff_press_data_size)
    }
}
