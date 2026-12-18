## 2.0.0 [Unreleased]

### Breaking

- C API: Removed the internal building blocks: LZSS, Huffman, LZ4, CRC32, DXA key derivation, the Wolf 2.x cipher, SHA-512, the random number generators and the `.wolfx` helpers (`fnv1`, static and decrypt blobs, data offset, checksum). The Rust crate keeps them.
- WASM: Removed the internal building blocks: LZSS, Huffman, LZ4, CRC32, DXA key derivation, the Wolf 2.x cipher, SHA-512, the random number generators and the `.wolfx` helpers (`fnv1`, static and decrypt blobs, data offset, checksum). The Rust crate keeps them.
- Python: Replaced `game.decode_file(files, index)` with `DataFiles.decode(index)`, which no longer rebuilds the file list on every call.
- C API: `FenriirBuffer` has a `capacity` field. Leave it as returned and pass the whole struct to `fenriir_buffer_free`. Buffers are no longer copied to shrink them.

### Added

- Added `DataFiles::new`, `add`, `add_archive`, `decode_database` and `wolfx_dictionary`, and `game::project_name_bytes`.
- Added `FileType::parses_alone` and `Magic::encoded`.
- Added `wolfx::Dictionary::harvest_decoded`, shared by the Rust, C and WASM harvests, and `Dictionary.harvest_decoded` in Python.
- Added `game::wolfx_dictionary_of`, which `game::wolfx_dictionary` and the Python binding share.
- Added `game::is_project_for`, `is_dat_of`, `dat_project_key` and `sibling_is_pro`, shared with the Python binding.

### Changed

- Lowered the most a decompressed data file or save may claim to be from 256 MiB to 64 MiB: a file of minimal commands takes about 28 times its size once parsed.
- Made `Map`, `CommonEvents`, and `Database` validation stricter.
- Sped up `pro::find_k` hash comparison.
- Sped up `Builder::finish` on archives of many small files by reusing the LZ match finder's tables between files.
- Release archives now include the UberWolf and WolfSave MIT notices.

### Removed

- Removed unused `wolfx::Request`.
- Removed unused `rpg::coder::Sink::patch_u32`.

### Fixed

- Fixed `Game::extract_all` accepting names Windows cannot store: it now refuses `.`, `<>"|?*:`, control bytes, `CONIN$`, `CONOUT$` and `COM¹`-`COM³`/`LPT¹`-`LPT³`, on every platform, instead of failing halfway on Windows.
- Fixed `Builder::replace` and `Builder::node_mut` taking quadratic time in a large folder; they now use the same name index as `Builder::insert`.
- Fixed `Game::read_archive` returning a built-in key that does not open the archive when its crypt version is a stock one but its key is not.
- Fixed `Game::extract_all` failing halfway when one archive name is a file and another is a folder of the same path; it returns `GameError::Collision` before writing.
- Fixed `DataFiles::add_archive` and `DataFiles::add` comparing names ignoring only ASCII case, unlike `Game::extract_all`.
- Fixed `game::decode_file` panicking on an index past the end; it returns `WolfError::Invalid`.
- Fixed the exact LZ4 port being compiled, with dead-code warnings, when `lz4-exact` is off.
- Fixed `Map::parse` and `CommonEvents::parse` rejecting invalid legacy UTF-8 magic flags and oversized legacy `CommonEvent` modern tails.
- Fixed `Builder::set_root` not clearing `dxa::builder::Builder`'s cached child index.
- Fixed `Builder::insert` adding a duplicate name after a rename through `Builder::node_mut`.
- Fixed `v3_3` functions and `DataFile::finish` panicking on seed indices outside the header.
- Fixed damaged or crafted archives allocating gigabytes before their LZ sizes were checked. Compressed entries above 2 GiB are now rejected.
- Fixed `DataFiles::add_archive` accepting two data files whose names differ only in case; it returns `DxaError::Corrupt`, as `Game::extract_all` refuses them.
- Fixed `Decoded::is_utf8` reporting UTF-8 on unencrypted Wolf 3.x files.
- Fixed `lz4::compress_bound` overflow handling.
- Fixed 32-bit/WASM Huffman header size truncation.
- Fixed fallible allocation of the 32-bit/WASM Huffman header.
- Fixed `pro::dxarc_key` short `0xF1` carrier handling.
- Fixed DXA v1 rebuild compression.
- Fixed ChaCha20 `apply_at` 64-bit counter carry.
- Fixed Wolf 3.1 truncated key block handling.
- Fixed `Step::V2_0` short-header bounds checking.
- Fixed `Command::displayed_text` for `CommonEventByName` with 2-3 string arguments.
- Fixed `classify` excluding `SysDataBaseBasic.project`.
- Fixed small crafted archives using gigabytes for entry paths. All paths together are now limited to 64 MiB.
- Fixed `Builder::finish` writing unopenable archives from a `set_root` tree with empty, NUL or too long names.
- Fixed `Options::no_key` producing unreadable v5 and v6 archives. It is now ignored before v8.
- Fixed `Game::extract_all` failing halfway when a later archive needs a folder where an earlier archive wrote a file; it returns `GameError::Collision` before writing that archive. Names that differ only in case are matched too.

### C API

- Added reading and writing save files.
- Added `fenriir_archive_open_borrowed`, which avoids a second copy of an archive in memory (it still copies an archive with Wolf's whole-file cipher (3.31+) while decrypting it).
- Game paths are the filesystem's own bytes on Unix, so a non-UTF-8 path is accepted and returned unchanged. Windows still takes UTF-8.
- Rejected unsupported file types in `fenriir_to_json` before decoding.
- Decoded Shift-JIS paths in `fenriir_classify`.
- Preserved raw non-UTF-8 prefix bytes in `fenriir_project_name`.
- Callers must synchronize allocator registration and panic handler changes with library use.
- `fenriir_set_allocator` accepts one callback pair in both builds.
- `fenriir_set_allocator` returns `false` for missing callbacks or repeat calls.
- `fenriir_set_panic_handler(NULL)` restores the default without `std`.
- Fixed the C library's allocator copying on every `realloc` and clearing zeroed tables itself when no host allocator is set.
- Fixed `fenriir_read_archive` returning a built-in key that does not open the archive when its crypt version is a stock one but its key is not.
- Fixed `fenriir_decoded_is_utf8` reporting UTF-8 on unencrypted Wolf 3.x files.
- Fixed the C `.wolfx` dictionary failing on a broken file that is neither a map nor common events.
- Fixed `fenriir_set_allocator` and `fenriir_set_panic_handler` accepting `NULL` safely across the C ABI.
- Fixed `fenriir_sha512_hash` rejecting null pointers with non-zero length.

### WASM

- Added `entryName`, the relative path an entry extracts to, decoded from the archive's code page.
- Added reading and writing save files.
- Validated paired `DataBase`/`Project` types in `parseDatabase`/`DataFiles::parse`.
- Avoided full-list scans on `DataFiles::add`.
- Fixed TypeScript optional parameter types for `DumpOptions` and `Uint8Array[]`.
- Fixed Windows `\` path handling in `isCarrier`/`DataFiles`.
- Fixed `projKey` validation to be strict.
- Fixed `undefined` option fields.
- Fixed TypeScript `DumpOptions` typing.

### Python

- Added Python bindings.

## 1.0.0

- Initial release.
