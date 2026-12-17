# fenriir-capi

C bindings for [`fenriir`](..).

## Installation

Download the `std` or `nostd` archive for your platform (`fenriir-<target>-<std|nostd>.tar.gz`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases/latest), or install from the repository root with [cargo-c](https://github.com/lu-zero/cargo-c).

```sh
cargo cinstall --release -p fenriir-capi --prefix=/usr/local
```

## Usage

[`basic.c`](examples/basic.c) - Rename the first map event and repack the archive.

From `capi/` with the installed library on the search path, compile and run the C17 application.

```sh
cc -std=c17 examples/basic.c examples/yyjson/yyjson.c $(pkg-config --cflags --libs fenriir) -o basic
./basic Data.wolf edited.wolf
```

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Read and rebuild archives

Open the archive with automatic key detection. A null handle signals failure through `FenriirError`.

```c
FenriirError error = FENRIIR_ERROR_OK;
FenriirArchive* archive = fenriir_archive_open(bytes, size, NULL, NULL, 0, &error);
if (archive) {
    printf("%zu entries", fenriir_archive_entry_count(archive));
    fenriir_archive_free(archive);
} else {
    puts(fenriir_error_name(error));
}
```

Use `fenriir_archive_read` for the entry bytes and `fenriir_archive_rebuild` for edits. Calling `fenriir_builder_finish` consumes the builder even on failure.

### Inspect a game and edit records

Use `fenriir_game_open` to discover archives in a game directory. [Inspect the game](examples/inspect.c) before [replacing an entry](examples/repack.c).

Keep the `fenriir_decoded_load` handle to restore the original encoding with `fenriir_decoded_encode`. For saves, edit the JSON from `fenriir_save_to_json` and pass it to `fenriir_save_from_json`. See [editing the title](examples/edit_title.c) and [reading a save](examples/save.c).

### Open protected files

Use `fenriir_pro_dxarc_key` with a [Pro carrier](examples/pro.c). [WolfX assets](examples/wolfx.c) use a dictionary built from game data.

### Runtime callbacks

Build with `cargo build --release --no-default-features -p fenriir-capi`.

Call `fenriir_set_allocator(host_alloc, host_free)` before any other library call to use a custom allocator in either build. It returns `true` once, and `false` for a missing callback or a repeated registration. It does not detect earlier allocations: register before any other call, since a block the library allocated earlier would be freed with `host_free`. With `std`, the system allocator is the default. Without `std`, register before any allocating operation. Serialize registration and finish it before any thread uses the Rust global allocator. No allocations may be outstanding. Both callbacks must remain valid for the life of the process, work on every calling thread and never unwind or reenter the library.

- `uint8_t *host_alloc(size_t size, size_t align)` (`FenriirAllocFn`) returns at least `size` writable bytes aligned to `align` (a power of two), or `NULL` on failure. Live allocations must not overlap. Allocation failure can terminate the program.
- `void host_free(uint8_t *ptr, size_t size, size_t align)` (`FenriirFreeFn`) receives the original pointer, size and alignment and returns nothing. An arena may defer reclamation until all allocations are released.

See [`to_json.c`](examples/to_json.c) with `FENRIIR_NO_STD` defined.

With `std`, `fenriir_set_panic_handler` does nothing. Without `std`, pass a `void host_panic(void)` callback (`FenriirPanicFn`) or `NULL` to restore the default. Synchronize handler changes with all library calls and other handler changes. Handlers must remain valid for the life of the process and never return, unwind or reenter the library. The default calls `abort()` on hosted targets and spins on bare metal (`target_os = "none"`).

The API is documented on its declarations in the `fenriir/fenriir.h` header.

### Safety contract

Every function shares one contract, so it is not repeated on each. Every pointer argument must be valid for the access its type and any paired length imply (a null pointer is accepted only where a function says so). A handle must come from its matching constructor and not yet have been freed. `error`, when non-null, must point to a writable `FenriirError`. A function that returns a borrowed pointer (names, payloads, keys) keeps it valid only while its handle lives.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
