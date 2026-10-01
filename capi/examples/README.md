# C API examples

- [`roundtrip.c`](roundtrip.c) - the whole round trip: decode every map, common-event file and `Game.dat` to JSON and back, repack the archive, and check that with nothing edited it is byte for byte the original. Supply an event name to rename the first event on each map.
- [`to_json.c`](to_json.c) - a JSON manifest of an archive (id, path, size) built with [yyjson](https://github.com/ibireme/yyjson) (vendored in `yyjson/`, MIT licensed), with the library's own JSON for `Game.dat` spliced in. Entry paths are raw bytes in the game's code page, so each byte is written as the Latin-1 code point of the same value; a consumer who knows the code page recovers the original bytes from the low 8 bits of each code point.

```
usage: roundtrip <in.wolf> <out.wolf> [archive key] [event name]
usage: to_json <Data.wolf> [out.json]
```

The archive key is only needed for an archive not keyed with one of Wolf's own.

## Building

Build the library, then compile an example against it. `fenriir/fenriir.h` is written by `cargo cbuild`/`cargo cinstall`; otherwise generate it with cbindgen:

```bash
cargo build --release -p fenriir-capi
cd capi && cbindgen --config cbindgen.toml --output ../target/include/fenriir/fenriir.h
```

From `capi/examples`:

```bash
# Linux/macOS
clang -std=c17 -I ../../target/include roundtrip.c yyjson/yyjson.c \
    -o roundtrip ../../target/release/libfenriir.a -lpthread -ldl -lm

# Windows (clang targeting MSVC)
clang -std=c17 -I ../../target/include roundtrip.c yyjson/yyjson.c \
    -o roundtrip.exe ../../target/release/fenriir.lib \
    -lws2_32 -luserenv -lntdll -lbcrypt -lsynchronization
```

`to_json` builds the same way with `to_json.c yyjson/yyjson.c` as the sources. On Windows, linking `fenriir.lib` is static; to use the DLL instead, link `fenriir.dll.lib` and put `fenriir.dll` next to the executable.

The examples use the default `std` build, so they don't call `fenriir_set_allocator`. Compiling `to_json.c` with `-DFENRIIR_NO_STD` registers `malloc`/`free` hooks for a `no_std` build, which needs `-Zbuild-std=core,alloc` and `-C panic=abort` to link.
