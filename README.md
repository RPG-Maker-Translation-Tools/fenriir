# fenriir

Fenriir unpacks and writes back [Wolf RPG Editor](https://www.silversecond.com/WolfRPGEditor/) games. Its goals are byte-exact round-tripping, and it was tested on hundreds of games from Wolf RPG contests. The name is a wordplay between the Norse mythology wolf and the destructive ideology of rewriting everything in Rust (RIIR).

Ports:

- [C API](capi/README.md) ([C17 example](capi/README.md#getting-started)).
- [WASM](wasm/README.md) ([browser and Node.js examples](wasm/README.md#getting-started)).
- [Python](python/README.md) ([Python 3.10 example](python/README.md#getting-started)).

## Installation

Requires Rust 1.88 or newer.

```bash
cargo add fenriir
```

### Features

| Feature | Gives you |
| --- | --- |
| _(none)_ | Ciphers, archives, the data model, Wolf Pro keys and the `.wolfx` cracker. `no_std` + `alloc`. |
| `std` _(default)_ | Enables `game` for filesystem access. |
| `lz4-exact` _(default)_ | Uses Wolf's LZ4 compression settings to reproduce the original bytes. Disabling it can change the compressed output. |
| `serde` | `Serialize`/`Deserialize` for the whole data model. |

## Usage

### Rename a map event

Rename the first event on a map and repack the archive. Pass `&[]` to try the built-in archive keys.

```rust,no_run
use fenriir::{
    dxa::detect,
    rpg::{
        bytes::Bytes,
        coder::{Decoded, FileType},
        encoder::DataFile,
        map::Map,
    },
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read("Data.wolf")?;
    let (archive, _) = detect::open(&bytes, &[])?;
    let mut builder = archive.rebuild()?;

    for entry in archive.entries() {
        if !entry.path.to_ascii_lowercase().ends_with(b".mps") {
            continue;
        }
        let raw = archive.read(entry)?;
        let decoded = Decoded::load(&raw, FileType::Map, None)?;
        let mut map = Map::parse(&mut decoded.cursor())?;
        let Some(event) = map.events.first_mut() else { continue };
        event.name = Bytes::borrowed(b"Opening");
        map.validate()?;

        // Put the original encryption and compression back.
        let mut file = DataFile::from_decoded(&decoded);
        file.set_payload(map.dump());
        builder.replace(&entry.path, file.finish()?);
        break;
    }

    std::fs::write("Edited.wolf", builder.finish()?)?;
    Ok(())
}
```

### Examples and tests

- [Examples guide](./examples/README.md)
- [Test guide](./tests/README.md)

### Strings

Text fields use `rpg::bytes::Bytes`. Check `is_utf8` on the model before decoding text. Older Japanese games commonly use Shift-JIS. Encode replacements in the same character set.

With `serde`, valid UTF-8 serialises as a string and anything else as a list of numbers, so both survive the trip back.

`Game::extract_all` keeps UTF-8 file names and tries the archive code page for other names. If decoding fails, it escapes non-ASCII bytes and `%` as `%XX`. It refuses names that Windows would silently change, and stops if two entries of one archive map to the same file.

### Wolf Pro

Use `pro::dxarc_key` on the game's carrier file to open a Pro archive. The editor password is separate. `pro::protection_key` can recover it from `Game.dat` for v1 and v2. Version 3.5 stores only a hash, so `pro::find_k_in_file` can check a candidate password.

For individual `.wolfx` assets, collect values from the game's event scripts with `game::wolfx_dictionary` and pass the dictionary to `wolfx::crack`.

### Save files

`rpg::save::Save` reads a `Save/*.sav` and writes it back. Use the matching `CDataBase.project` to look up variable names for values such as gold and inventory. Other records use numbered fields.

| Saves from | File versions | Status |
| --- | --- | --- |
| Wolf 2.x | up to `0x8E` | Read and write, byte-exact. |
| Wolf 3.3x | `0x92` | Read and write. The compressed bytes may differ from the game's. |
| Wolf 3.5 editor and 3.7 | - | Not supported. |
| Anything else | `0x8F`-`0x91`, above `0x92` | Refused. |

### Limitations

- Repacking a pre-3.x archive can differ from the original by a few bytes of unused padding.
- Of the encrypted archive formats, only a repacked Pro Ver1.2 archive has been run in the game.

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
