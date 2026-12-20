# Examples

Run from the repository root. Examples that write a single output file refuse to overwrite an existing file (`unpack` overwrites existing files in `<output dir>`).

## [`basic.rs`](basic.rs)

Renames the first event of the first map that has one and repacks the archive. The same flow as the [README](../README.md#usage).

```bash
cargo run --release --example basic -- Data.wolf edited.wolf
```

## [`primitives.rs`](primitives.rs)

Generate three seed bytes with Wolf's MSVC generator and round-trip a Wolf 2.x payload. Verify an LZSS and Huffman round trip with Wolf's SHA-512 and check the LZ4 output bound.

```sh
cargo run --example primitives
```

## [`unpack.rs`](unpack.rs)

Extracts every data archive of a game directory, trying the built-in keys.

```bash
cargo run --release --example unpack -- "/path/to/game" unpacked
```

## [`edit_title.rs`](edit_title.rs)

Changes the title in `Game.dat`, adjusts the stored sizes and offsets, and restores the original encryption and compression.

```bash
cargo run --release --example edit_title -- Game.dat Edited.dat
```

## [`repack.rs`](repack.rs)

Replaces one file of an archive, such as the `Edited.dat` above, and repacks it.

```bash
cargo run --release --example repack -- Data.wolf BasicData/Game.dat Edited.dat Edited.wolf
```

`Builder::new(generation)` plus `insert` packs a new archive from scratch.

## [`to_json.rs`](to_json.rs)

Writes a JSON manifest of an archive with `Game.dat` spliced in. Entry path bytes are written as Latin-1 code points.

```bash
cargo run --release --example to_json --features serde -- Data.wolf [out.json]
```

## [`pro.rs`](pro.rs)

Derives a Wolf Pro archive key from the carrier file and lists the archive.

```bash
cargo run --release --example pro -- Game.wolf BasicData.wolf
```

## [`wolfx.rs`](wolfx.rs)

Harvests a dictionary from a game's event scripts and cracks one `.wolfx` asset with it.

```bash
cargo run --release --example wolfx -- "/path/to/game" Title.png.wolfx Title.png
```

## [`inspect.rs`](inspect.rs)

A tour of the high-level `game` module: open a game, decode its data files, parse each one. Also reports whether the game is Wolf Pro, recovers its archive key when it is, and harvests the dictionary a `.wolfx` file would be cracked against. Nothing is written to disk.

```bash
cargo run --release --example inspect -- "/path/to/game"
```

## [`dump_text.rs`](dump_text.rs)

Prints every piece of text a player would see: messages, choices, text pictures and the like, via [`Command::displayed_text`](../src/rpg/command.rs). Text is decoded with `encoding_rs` according to the file's own `is_utf8` flag: UTF-8 for Wolf 3.x, Shift-JIS otherwise.

```bash
cargo run --release --example dump_text -- "/path/to/game"
```

## [`fixture_check.rs`](fixture_check.rs)

The byte-exact round-trip check the writers are held to, against any game on disk (the same code runs as `tests/real_game.rs`). Every data file, archive and `Save/*.sav` is decoded and written back, and a mismatch is reported with the offset it first differs at.

```bash
cargo run --release --example fixture_check -- "/path/to/game"
```

Several folders can be given at once, separated the way `PATH` is.

## [`save.rs`](save.rs)

Reads one save into its records, checks it writes back to the same bytes, and prints the game's variable database by name. Both generations of [save files](../README.md#save-files) are read. The game folder defaults to the one above the save's `Save` folder and is only needed for the names; `--payload` writes the decrypted payload out for analysis. Also edit the first part's name in memory without changing the input file.

```bash
cargo run --release --example save -- "/path/to/Save/SaveData01.sav" [--game "/path/to/game"] [--payload decrypted.bin]
```
