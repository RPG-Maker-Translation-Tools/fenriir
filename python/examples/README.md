# Python examples

[Install the wheel](../README.md#installation) and run from the repository root. Substitute your game paths and choose new output names.

## [`basic.py`](basic.py)

Rename the first map event and repack the archive.

```sh
python python/examples/basic.py Data.wolf edited.wolf
```

## [`primitives.py`](primitives.py)

Generate seed bytes and round-trip a Wolf 2.x payload. Verify an LZSS and Huffman round trip with Wolf's SHA-512 and check the LZ4 output bound.

```sh
python python/examples/primitives.py
```

## [`unpack.py`](unpack.py)

Extract the game archives to a new directory.

```sh
python python/examples/unpack.py Game extracted
```

## [`edit_title.py`](edit_title.py)

Change the title and restore the original file encoding.

```sh
python python/examples/edit_title.py Game.dat Edited.dat "New title"
```

## [`repack.py`](repack.py)

Replace an entry while retaining its metadata.

```sh
python python/examples/repack.py Data.wolf patched.wolf BasicData/Game.dat Edited.dat
```

## [`to_json.py`](to_json.py)

Write an archive manifest with the parsed Game.dat record. Omit the output to print it.

```sh
python python/examples/to_json.py Data.wolf manifest.json
```

## [`pro.py`](pro.py)

Derive the archive key from the carrier and list entries.

```sh
python python/examples/pro.py Game.wolf BasicData.wolf
```

## [`wolfx.py`](wolfx.py)

Build a dictionary from game events and recover one asset.

```sh
python python/examples/wolfx.py Game image.wolfx image.png
```

## [`inspect_game.py`](inspect_game.py)

Summarize the game and its records. This port of `inspect.rs` uses a different name to avoid shadowing Python’s `inspect` module. An optional output directory also extracts files and prints JSON.

```sh
python python/examples/inspect_game.py Game
```

## [`dump_text.py`](dump_text.py)

Print dialogue with the event and page that display it.

```sh
python python/examples/dump_text.py Game
```

## [`fixture_check.py`](fixture_check.py)

Compare data files and rebuilt archives byte for byte, including padding. Compare saves by payload.

```sh
python python/examples/fixture_check.py Game
```

## [`save.py`](save.py)

Read and verify a save. Optionally export the payload or use the game database to name variables. Also edit the first part’s name in memory without changing the input file.

```sh
python python/examples/save.py SaveData01.sav --payload payload.bin --game Game
```
