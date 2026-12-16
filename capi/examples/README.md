# C API examples

Run from `capi/examples` once [built](#building).

The archive key is only needed for an archive not keyed with one of Wolf's own. JSON is read with [yyjson](https://github.com/ibireme/yyjson), vendored in `yyjson/` under the MIT license.

## [`basic.c`](basic.c)

Rename the first map event and repack the archive.

```sh
./basic <Data.wolf> <edited.wolf>
```

## [`primitives.c`](primitives.c)

Generate three seed bytes with Wolf's MSVC generator and round-trip a Wolf 2.x payload. Verify an LZSS and Huffman round trip with Wolf's SHA-512 and check the LZ4 output bound.

```sh
./primitives
```

## [`unpack.c`](unpack.c)

Extract every data archive of a game.

```sh
./unpack <game dir> <output dir>
```

## [`edit_title.c`](edit_title.c)

Change the title in `Game.dat`.

```sh
./edit_title <Game.dat> <edited.dat>
```

## [`repack.c`](repack.c)

Replace one file and repack.

```sh
./repack <Data.wolf> <entry path> <file> <edited.wolf>
```

## [`save.c`](save.c)

Check a save writes back and print its variables by name. Also edit the first part’s name in memory without changing the input file.

```sh
./save <file.sav> [--game <game dir>] [--payload <out>]
```

## [`pro.c`](pro.c)

Derive a Wolf Pro key and list the archive.

```sh
./pro <Game.wolf> <BasicData.wolf>
```

## [`wolfx.c`](wolfx.c)

Crack one `.wolfx` asset with the game's own dictionary.

```sh
./wolfx <game dir> <asset.wolfx> <output>
```

## [`inspect.c`](inspect.c)

Parse and summarise a game's data files.

```sh
./inspect <game dir>
```

## [`dump_text.c`](dump_text.c)

Print the displayed text.

```sh
./dump_text <game dir>
```

## [`fixture_check.c`](fixture_check.c)

Every data file to JSON and back and every archive repacked, byte for byte.

```sh
./fixture_check <game dir>...
```

## [`to_json.c`](to_json.c)

A JSON manifest of an archive, with `Game.dat` spliced in. Entry path bytes are written as Latin-1 code points.

```sh
./to_json <Data.wolf> [out.json]
```

## Building

Build the library, then compile an example against it. `fenriir/fenriir.h` is written by `cargo cbuild`/`cargo cinstall`; otherwise generate it with cbindgen:

```bash
cargo build --release -p fenriir-capi
cd capi && cbindgen --config cbindgen.toml --output ../target/include/fenriir/fenriir.h
```

From `capi/examples`, replacing `fixture_check` with the example to build:

```bash
# Linux/macOS
clang -std=c17 -D_DEFAULT_SOURCE -I ../../target/include fixture_check.c \
    -o fixture_check ../../target/release/libfenriir.a -lpthread -ldl -lm

# Windows (clang targeting MSVC; add yyjson/yyjson.c for examples that parse JSON)
clang -std=c17 -I ../../target/include fixture_check.c \
    -o fixture_check.exe ../../target/release/fenriir.lib \
    -lws2_32 -luserenv -lntdll -lbcrypt -lsynchronization
```

On Windows, linking `fenriir.lib` is static; to use the DLL instead, link `fenriir.dll.lib` and put `fenriir.dll` next to the executable.

The examples use the default `std` build, so they don't call `fenriir_set_allocator`. Compiling `to_json.c` with `-DFENRIIR_NO_STD` registers `malloc`/`free` hooks for a `no_std` build (`cargo build --release --no-default-features -p fenriir-capi`).
