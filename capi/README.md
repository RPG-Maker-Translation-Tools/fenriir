# fenriir-capi

C bindings for [`fenriir`](..).

## Installation

Download the `std` or `nostd` archive for your platform (`fenriir-<target>-<std|nostd>.tar.gz`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases/latest), or install from the repository root with [cargo-c](https://github.com/lu-zero/cargo-c).

```sh
cargo cinstall --release -p fenriir-capi --prefix=/usr/local
```

## Getting started

[`roundtrip.c`](examples/roundtrip.c) - Rename the first event on each map, re-encode the data and repack the archive. The empty key argument selects built-in keys. Omit both trailing arguments for a byte comparison.

From `capi/` with the installed library on the search path, compile and run the C17 application.

```sh
cc -std=c17 examples/roundtrip.c examples/yyjson/yyjson.c $(pkg-config --cflags --libs fenriir) -o roundtrip
./roundtrip Data.wolf edited.wolf "" Opening
```

See [build details and the JSON exporter](examples/README.md).

### no_std

Build with `cargo build --release --no-default-features -p fenriir-capi`.

Call `fenriir_set_allocator(host_alloc, host_free)` once before any other library call. Keep both callbacks valid for the lifetime of the process. They must work on every calling thread and must never unwind or call back into the library.

- `uint8_t *host_alloc(size_t size, size_t align)` (`FenriirAllocFn`) returns at least `size` writable bytes aligned to `align` (a power of two), or `NULL` on failure. Live allocations must not overlap. Allocation failure can terminate the program.
- `void host_free(uint8_t *ptr, size_t size, size_t align)` (`FenriirFreeFn`) receives the original pointer, size and alignment and returns nothing. An arena may defer reclamation until all allocations are released.

See [`to_json.c`](examples/to_json.c) with `FENRIIR_NO_STD` defined.

Optionally call `fenriir_set_panic_handler(host_panic)` once before any other library call. `void host_panic(void)` (`FenriirPanicFn`) runs on every panic and must never return or unwind. Without it, panics call `abort()` on hosted targets and spin on bare metal (`target_os = "none"`), so hosted targets must provide `abort()`.

## API

For calls with a `FenriirError` output, check it against `FENRIIR_ERROR_OK`. Constructors can return `NULL`. Define `FENRIIR_NO_STD` before including the header for a build without filesystem support.

| Functions | Behavior |
| --- | --- |
| `fenriir_set_allocator`, `fenriir_set_panic_handler`, `fenriir_version` | Register allocation hooks and an optional panic handler, or query the library version. |
| `fenriir_archive_open`, `fenriir_archive_open_with_key`, `fenriir_archive_free` | Open a `FenriirArchive` with automatic key detection or an explicit key. |
| `fenriir_archive_info`, `fenriir_archive_entry_count`, `fenriir_archive_entry_name`, `fenriir_archive_entry_size`, `fenriir_archive_entry_info` | Inspect `FenriirArchiveInfo` and enumerate indexed `FenriirEntryInfo` records, names and sizes. |
| `fenriir_archive_key`, `fenriir_archive_read`, `fenriir_archive_read_raw`, `fenriir_archive_rebuild` | Retrieve the key, read decoded or raw entries, or seed a builder from the original archive. |
| `fenriir_detect`, `fenriir_detect_crypt_version` | Identify a buffer and its encryption version through `FenriirDetected` and its `FenriirDetectedKind`. |
| `fenriir_known_key_count`, `fenriir_known_key`, `fenriir_key_for` | Enumerate `FenriirKnownKey` records or choose a key by encryption version. |
| `fenriir_buffer_free` | Release owned `FenriirBuffer` output. |
| `fenriir_builder_options_wolf`, `fenriir_builder_new`, `fenriir_builder_free` | Select Wolf defaults, create a `FenriirBuilder` for a `FenriirGeneration` or discard an unfinished builder. |
| `fenriir_builder_set_key`, `fenriir_builder_set_crypt_version`, `fenriir_builder_set_options`, `fenriir_builder_get_options` | Configure the key, encryption version and `FenriirEncodeOptions`. |
| `fenriir_builder_insert`, `fenriir_builder_replace`, `fenriir_builder_set_entry_meta`, `fenriir_builder_finish` | Insert or replace files and set entry metadata. Finishing consumes the builder even on failure and returns archive bytes on success. |
| `fenriir_decoded_load`, `fenriir_decoded_free`, `fenriir_decoded_payload`, `fenriir_decoded_prefix` | Load a `FenriirDecoded` file and access its payload and prefix. |
| `fenriir_decoded_file_type`, `fenriir_decoded_is_utf8`, `fenriir_decoded_was_encrypted`, `fenriir_decoded_proj_key` | Inspect `FenriirFileType`, text encoding, encryption and project key. |
| `fenriir_decoded_step_count`, `fenriir_decoded_step_kind`, `fenriir_decoded_encode` | Inspect each `FenriirStepKind` and re-encode a payload with the original transformations. |
| `fenriir_decode`, `fenriir_project_key` | Decode a payload directly or obtain the project key. |
| `fenriir_decoded_to_json`, `fenriir_database_decoded_to_json`, `fenriir_to_json`, `fenriir_database_to_json` | Export a single file or a paired database and project to JSON, from decoded handles or raw inputs. |
| `fenriir_from_json`, `fenriir_database_from_json` | Serialize a JSON model back to one file or a database pair. |
| `fenriir_commands_json`, `fenriir_command_kind_name`, `fenriir_magic`, `fenriir_file_type_name` | Inspect event commands, command names, file signatures and type labels. |
| `fenriir_error_name`, `fenriir_last_error_message` | Resolve an error code or read the last thread-local UTF-8 detail. Without `std` the message is empty. |
| `fenriir_game_open`, `fenriir_game_free`, `fenriir_game_root`, `fenriir_game_data_folder` | With `std`, open a `FenriirGame` and locate its root and data folder. |
| `fenriir_game_archive_count`, `fenriir_game_archive_path`, `fenriir_game_has_executable`, `fenriir_game_is_pro`, `fenriir_game_carrier`, `fenriir_game_pro_archive_key` | Enumerate game archives and inspect executable, carrier and Wolf Pro information. |
| `fenriir_game_extract_all`, `fenriir_read_archive` | Extract the game or read an archive from disk. |
| `fenriir_datafiles_load`, `fenriir_datafiles_free`, `fenriir_datafiles_count`, `fenriir_datafiles_name`, `fenriir_datafiles_file_type` | Load a `FenriirDataFiles` collection and enumerate names and formats. |
| `fenriir_datafiles_raw`, `fenriir_datafiles_decode`, `fenriir_datafiles_to_json`, `fenriir_datafiles_wolfx_dictionary` | Access raw, decoded or JSON data and collect a WolfX dictionary. |
| `fenriir_classify`, `fenriir_project_name`, `fenriir_is_carrier` | Classify paths, derive project names and identify carriers. |
| `fenriir_lzss_encode`, `fenriir_lzss_decode`, `fenriir_lzss_decoded_size`, `fenriir_huffman_encode`, `fenriir_huffman_decode`, `fenriir_huffman_decoded_size` | Encode, decode or size LZSS and Huffman data. |
| `fenriir_lz4_compress`, `fenriir_lz4_compress_bound`, `fenriir_crc32` | Bound and compress LZ4 output or compute a CRC. |
| `fenriir_key_create_v8`, `fenriir_key_create_v5`, `fenriir_key_apply`, `fenriir_wolf2_decrypt`, `fenriir_wolf2_encrypt` | Derive and apply archive keys or transform Wolf2 data. |
| `fenriir_sha512_hash`, `fenriir_sha512_digest` | Calculate Wolf's modified SHA-512 digest. |
| `fenriir_rng_new`, `fenriir_rng_free`, `fenriir_rng_next`, `fenriir_rng_next_u8`, `fenriir_rng_next_shr12`, `fenriir_gen_mt_seed` | Create a `FenriirRng` by `FenriirRngKind`, draw values or generate a Mersenne Twister seed. |
| `fenriir_pro_dxarc_key`, `fenriir_pro_protection_key`, `fenriir_pro_validate_protection_key` | Obtain a `FenriirProArchiveKey` with its `FenriirProVersion` or derive and validate a protection key. |
| `fenriir_pro_unprotect_v1_dat`, `fenriir_pro_unprotect_v1_project`, `fenriir_pro_unprotect_v35_project`, `fenriir_pro_unprotect_v35_dat`, `fenriir_pro_game_dat_update_size` | Select a `FenriirUnprotectKind` for Pro v1 DAT files, process project and v3.5 data and update the Game.dat size. |
| `fenriir_dictionary_new`, `fenriir_dictionary_free`, `fenriir_dictionary_add_key`, `fenriir_dictionary_add_string`, `fenriir_dictionary_add_int` | Populate a `FenriirDictionary` with keys and variable values. |
| `fenriir_dictionary_counts`, `fenriir_dictionary_to_json`, `fenriir_wolfx_harvest` | Read `FenriirDictionaryCounts`, export JSON or harvest values from a file. |
| `fenriir_cracked_free`, `fenriir_wolfx_decrypt`, `fenriir_wolfx_crack` | Decrypt with a key or search with a dictionary for a `FenriirCracked` result. |
| `fenriir_cracked_payload`, `fenriir_cracked_data_offset`, `fenriir_cracked_key`, `fenriir_cracked_magic_str`, `fenriir_cracked_magic_int` | Inspect the recovered payload, offset, key and magic values. |
| `fenriir_wolfx_fnv1`, `fenriir_wolfx_static_blob`, `fenriir_wolfx_decrypt_blob`, `fenriir_wolfx_data_offset`, `fenriir_wolfx_validate_checksum` | Compute the WolfX hash, access or decrypt blobs, locate data and check its checksum. |

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
