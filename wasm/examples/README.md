# WebAssembly examples

Run from the repository root. Build the Node.js package first.

```sh
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

Each Rust example has a Node.js counterpart. Where the Rust example takes a game directory, most of these take an archive.

## [`basic.mjs`](basic.mjs)

Rename the first map event and repack the archive.

```sh
node wasm/examples/basic.mjs Data.wolf edited.wolf
```

## [`primitives.mjs`](primitives.mjs)

Generate three seed bytes with Wolf's MSVC generator and round-trip a Wolf 2.x payload. Verify an LZSS and Huffman round trip with Wolf's SHA-512 and check the LZ4 output bound.

```sh
node wasm/examples/primitives.mjs
```

## [`unpack.mjs`](unpack.mjs)

Extract an archive.

```sh
node wasm/examples/unpack.mjs Data.wolf <output dir>
```

## [`edit_title.mjs`](edit_title.mjs)

Change the title in `Game.dat`.

```sh
node wasm/examples/edit_title.mjs Game.dat Edited.dat
```

## [`repack.mjs`](repack.mjs)

Replace one file and repack.

```sh
node wasm/examples/repack.mjs Data.wolf <entry path> <file> edited.wolf
```

## [`to_json.mjs`](to_json.mjs)

Write a JSON manifest of an archive.

```sh
node wasm/examples/to_json.mjs Data.wolf [out.json]
```

## [`fixture_check.mjs`](fixture_check.mjs)

Parse and write back every data file and repack every archive, byte for byte.

```sh
node wasm/examples/fixture_check.mjs <game dir>...
```

## [`save.mjs`](save.mjs)

Check a save writes back and print its variables by name. Also edit the first part’s name in memory without changing the input file.

```sh
node wasm/examples/save.mjs <file.sav> [BasicData.wolf] [payload out]
```

## [`pro.mjs`](pro.mjs)

Derive a Wolf Pro key and list the archive.

```sh
node wasm/examples/pro.mjs Game.wolf BasicData.wolf
```

## [`wolfx.mjs`](wolfx.mjs)

Crack one `.wolfx` asset.

```sh
node wasm/examples/wolfx.mjs Data.wolf <asset.wolfx> <output>
```

## [`inspect.mjs`](inspect.mjs)

Parse and summarise an archive's data files.

```sh
node wasm/examples/inspect.mjs Data.wolf
```

## [`dump_text.mjs`](dump_text.mjs)

Print the displayed text.

```sh
node wasm/examples/dump_text.mjs Data.wolf
```

## [`index.html`](index.html)

Rename the first map event in the browser. Open <http://127.0.0.1:8000/examples/> after:

```sh
wasm-pack build wasm --release --target web
python -m http.server --bind 127.0.0.1 --directory wasm
```
