# Examples

Run any of these with `cargo run --release --example <name> -- <args>`.

## `inspect.rs`

A tour of the high-level `game` module: open a game, decode its data files, parse each one. Also reports whether the game is Wolf Pro, recovers its archive key when it is, and harvests the dictionary a `.wolfx` file would be cracked against. Nothing is written to disk.

```bash
cargo run --release --example inspect -- "/path/to/game"
```

## `dump_text.rs`

Prints every piece of text a player would see: messages, choices, text pictures and the like, via [`Command::displayed_text`](../src/rpg/command.rs). Text is decoded with `encoding_rs` according to the file's own `is_utf8` flag: UTF-8 for Wolf 3.x, Shift-JIS otherwise.

```bash
cargo run --release --example dump_text -- "/path/to/game"
```

## `fixture_check.rs`

The byte-exact round-trip check the writers are held to, against any game on disk (the same code runs as `tests/real_game.rs`). Every data file, archive and `Save/*.sav` is decoded and written back, and a mismatch is reported with the offset it first differs at.

```bash
cargo run --release --example fixture_check -- "/path/to/game"
```

Several folders can be given at once, separated the way `PATH` is.

## `save.rs`

Reads one save into its records, checks it writes back to the same bytes, and prints the game's variable database by name. Both generations of [save files](../README.md#save-files) are read. The game folder defaults to the one above the save's `Save` folder and is only needed for the names; `--payload` writes the decrypted payload out for analysis.

```bash
cargo run --release --example save -- "/path/to/Save/SaveData01.sav" [--game "/path/to/game"] [--payload decrypted.bin]
```

## `pack_fixtures.rs`

Writes the archives this crate's packer produces (`fixtures/pack_v{5,6,8}.bin`) so DxLib can check them with `verify_pack.cpp` from [`tools/dxlib-vectors/`](../tools/dxlib-vectors/). For DXA v5 this is the only verification available: DxLib's own v5 encoder crashes in a 64-bit Unicode build. `tests/dxa_archive_encode.rs` holds the packer to still producing exactly the committed bytes.

```bash
cargo run --release --example pack_fixtures
```
