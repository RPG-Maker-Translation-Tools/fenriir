# fenriir

Reads, decrypts, edits and writes back [Wolf RPG Editor](https://www.silversecond.com/WolfRPGEditor/) games: the `DXA` archives a game ships as, and the maps, databases, `Game.dat` and save files inside them. Writing back is byte-exact, tested on roughly a hundred real games, from the oldest openable Wolf generation up to 3.5. Runs on `no_std` with `alloc`.

Ports:

- [C API](capi/README.md) ([C17 example](capi/README.md#getting-started)).
- [WASM](wasm/README.md) ([browser and Node.js examples](wasm/README.md#getting-started)).

The name is a wordplay between the Norse mythology wolf and the destructive ideology of rewriting everything in Rust (RIIR).

## Installation

Requires Rust 1.88 or newer.

```bash
cargo add fenriir
```

## Usage

### Extract displayed text from maps

Print messages, choices and other text shown to the player. Add `encoding_rs` for older Japanese games (`cargo add encoding_rs`).

```rust,no_run
use fenriir::{dxa::detect, rpg::{coder::{Decoded, FileType}, map::Map}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let bytes = std::fs::read("Data.wolf")?;

// The key is worked out from the archive itself, against the built-in Wolf key table.
let (archive, _) = detect::open(&bytes, &[])?;

for entry in archive.entries() {
    if !entry.path.last_chunk::<4>().is_some_and(|ext| ext.eq_ignore_ascii_case(b".mps")) {
        continue;
    }

    let raw = archive.read(entry)?;
    let decoded = Decoded::load(&raw, FileType::Map, None)?;
    let map = Map::parse(&mut decoded.cursor())?;

    // Each map declares its own text encoding.
    let encoding = if map.is_utf8 { encoding_rs::UTF_8 } else { encoding_rs::SHIFT_JIS };
    for event in &map.events {
        for page in &event.pages {
            for command in &page.commands {
                for text in command.displayed_text() {
                    if !text.is_empty() {
                        println!("{}: {}", event.id, encoding.decode(text).0);
                    }
                }
            }
        }
    }
}
# Ok(())
# }
```

### Replace a file and repack the archive

`Archive::rebuild` turns an opened archive back into a `Builder`. Keys, order and compression are preserved, so only the entries you replace change.

```rust,no_run
use fenriir::dxa::detect;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// `rebuild` copies every file out, so the opened archive and its bytes can go before `finish`.
let mut builder = {
    let bytes = std::fs::read("Data.wolf")?;
    let (archive, _) = detect::open(&bytes, &[])?;
    archive.rebuild()?
};
// Refuse to produce an unchanged archive if the game uses a different path.
if !builder.replace(b"BasicData/CommonEvent.dat", std::fs::read("CommonEvent.dat")?) {
    return Err("CommonEvent.dat is missing from the archive".into());
}

std::fs::write("Edited.wolf", builder.finish()?)?;
# Ok(())
# }
```

`Builder::new(generation)` plus `insert` packs a new archive from scratch.

## Editing data files

`Map`, `Database`, `CommonEvents`, `GameDat` and friends are plain structs with public fields:

1. `parse` reads a decoded file. Editor data the crate does not understand is kept as is.
2. Edit the fields, then call `validate` to catch what the format cannot hold.
3. `dump` writes the decoded binary form.
4. `rpg::encoder::DataFile` puts the encryption and compression back on.

## Strings

**Text is never transcoded or guessed.** Strings are raw bytes, and `is_utf8` on the parsed value tells you the encoding: Shift-JIS for Wolf 2.x games, UTF-8 for 3.x.

With `serde`, valid UTF-8 serialises as a string and anything else as a list of numbers, so both survive the trip back.

`Game::extract_all` keeps UTF-8 file names. In other names, non-ASCII characters and `%` are written as `%XX`. It refuses names that Windows would silently change, and stops if two entries of one archive map to the same file.

## Features

| Feature | Gives you |
| --- | --- |
| _(none)_ | Ciphers, archives, the data model, Wolf Pro keys and the `.wolfx` cracker. `no_std` + `alloc`. |
| `std` _(default)_ | The `game` module: find a game on disk, detect its keys, extract it. |
| `lz4-exact` _(default)_ | Re-encodes 3.x data files to their original bytes. Without it, `lz4_flex` is used: the game still reads the output, but the bytes differ. |
| `serde` | `Serialize`/`Deserialize` for the whole data model. |

## Wolf Pro

The [`pro`](https://docs.rs/fenriir/latest/fenriir/pro/) module recovers a game's archive key and the protection key over its `BasicData` files. The [`wolfx`](https://docs.rs/fenriir/latest/fenriir/wolfx/) module cracks `.wolfx` assets using values collected from the game's own event scripts.

A Wolf 3.5 protection key cannot be recovered, because only its hash is stored. It _is_ possible to brute-force it, but you won't have the luck of brute-forcing your neighbor's Wi-Fi password here, m8.

## Save files

`rpg::save::Save` reads a `Save/*.sav` and writes it back. Only the variable database (gold, actor stats, inventory and so on) has names; other records are numbered fields.

| Saves from | File versions | Status |
| --- | --- | --- |
| Wolf 2.x | up to `0x8E` | Read and write, byte-exact. |
| Wolf 3.3x | `0x92` | Read and write. The compressed bytes may differ from the game's. |
| Wolf 3.7 | - | Not supported. |
| Anything else | `0x8F`-`0x91`, above `0x92` | Refused. |

## Limitations

- Repacking a pre-3.x archive can differ from the original by a few bytes of unused padding.
- Of the encrypted archive formats, only a repacked Pro Ver1.2 archive has been run in the game.

## Examples

| Example | What it shows |
| --- | --- |
| [`examples/inspect.rs`](examples/inspect.rs) | A tour of the `game` module: open, decode, parse. |
| [`examples/dump_text.rs`](examples/dump_text.rs) | Extract all displayed text from a game. |
| [`examples/save.rs`](examples/save.rs) | Read a save and print its variables by name. |
| [`capi/examples/roundtrip.c`](capi/examples/roundtrip.c) | Decode, convert to JSON, encode and repack from C. |
| [`capi/examples/to_json.c`](capi/examples/to_json.c) | Export JSON from C. |
| [`wasm/examples/roundtrip.cjs`](wasm/examples/roundtrip.cjs) | Decode, edit, encode and repack in Node.js. |
| [`wasm/examples/index.html`](wasm/examples/index.html) | Rename a map event in the browser and download the archive. |

Run a Rust example with `cargo run --release --example <name> -- <game dir>`. See [`examples/README.md`](examples/README.md) and [`capi/examples/README.md`](capi/examples/README.md) for details.

## Acknowledgements

- [UberWolf](https://github.com/Sinflower/UberWolf) by Sinflower is where this crate started: the ciphers, key derivations and data formats were reverse-engineered there. [MIT-licensed](./LICENSE-UberWolf).
- [WolfSave](https://github.com/Sinflower/WolfSave) by Sinflower is where the save layout comes from. [MIT-licensed](./LICENSE-WolfSave).
- [DxLib](https://dxlib.xsrv.jp/) by Takumi Yamada defines the archive format and its codecs.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
