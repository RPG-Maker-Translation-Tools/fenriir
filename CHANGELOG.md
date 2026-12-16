## 1.1.0 [Unreleased]

### Added

- Added Python bindings.

### Removed

- Removed unused `wolfx::Request`.
- Removed unused `rpg::coder::Sink::patch_u32`.

### Fixed

- Fixed `Map::parse` and `CommonEvents::parse` rejecting invalid legacy UTF-8 magic flags and oversized legacy `CommonEvent` modern tails.
- Fixed `Builder::set_root` not clearing `dxa::builder::Builder`'s cached child index.
- Fixed `Decoded::is_utf8` / `fenriir_decoded_is_utf8` reporting UTF-8 on unencrypted Wolf 3.x files.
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

### Changed

- Made `Map`, `CommonEvents`, and `Database` validation stricter.
- Sped up `pro::find_k` hash comparison.

### WASM

- Validated paired `DataBase`/`Project` types in `parseDatabase`/`DataFiles::parse`.
- Fixed TypeScript optional parameter types for `DumpOptions` and `Uint8Array[]`.
- Avoided full-list scans on `DataFiles::add`.
- Hardened `unpack.mjs`, `fixture_check.mjs`, and `to_json.mjs`.
- Fixed Windows `\` path handling in `isCarrier`/`DataFiles`.
- Fixed `projKey` validation to be strict.
- Fixed `undefined` option fields.
- Fixed TypeScript `DumpOptions` typing.
- Added reading and writing save files.

### C API

- Added reading and writing save files.
- Rejected unsupported file types in `fenriir_to_json` before decoding.
- Decoded Shift-JIS paths in `fenriir_classify`.
- Preserved raw non-UTF-8 prefix bytes in `fenriir_project_name`.
- Callers must synchronize allocator registration and panic handler changes with library use.
- `fenriir_set_allocator` accepts one callback pair in both builds.
- `fenriir_set_allocator` returns `false` for missing callbacks or repeat calls.
- `fenriir_set_panic_handler(NULL)` restores the default without `std`.
- Fixed `fenriir_set_allocator` and `fenriir_set_panic_handler` accepting `NULL` safely across the C ABI.
- Fixed `fenriir_sha512_hash` rejecting null pointers with non-zero length.

## 1.0.0

- Initial release.
