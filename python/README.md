# fenriir

Python bindings for [fenriir](../README.md).

## Installation

Download the wheel for your platform (`fenriir-<version>-cp310-abi3-<platform>.whl`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases) with `python -m pip install path/to/file.whl`. Wheels support standard GIL-enabled CPython 3.10+ on x86-64 Windows, Linux with glibc 2.28+ or Linux with musl 1.2+.

To install from source, you need maturin 1.16+. The Python profiles enable panic unwinding.

```sh
maturin develop -m python/Cargo.toml --profile python-dev
python -m unittest discover -s python/tests
```

## Usage

[`basic.py`](examples/basic.py) renames the first map event and repacks the archive. From the repository root, run `python python/examples/basic.py Data.wolf edited.wolf`.

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Archives

[Inspect a game](examples/inspect_game.py), [extract archives](examples/unpack.py) or [replace an entry](examples/repack.py).

- `Archive.open(data)` detects the key. Supply `key=...` for an explicit key or `extra_keys=[...]` to extend detection. The detection result is a `KnownKey`, custom key bytes or a version number when a carrier is required. Explicit opens have `detected = None`.
- Entry names and paths retain their code-page bytes. Entries keep the archive alive. Read lazily with `archive.read(entry)` or `archive.read_raw(entry)`.
- Start fresh with `Builder(Generation.V8)`. Methods `key` and `crypt_version` configure it in place. `replace` reports whether the file existed. `set_meta` updates attributes and timestamps by path.
- **Assign edited snapshots back** to `builder.options` and `builder.root`. For example, use `root = builder.root`, edit `root.children`, then set `builder.root = root`. This copies the whole tree. Prefer path operations for individual changes. Calling `finish()` consumes the builder even if encoding fails.
- `Game.open(path)` discovers a game. `Game.read_archive`, `game.extract_all` and `DataFiles.load(game)` use the core's filesystem and carrier handling. Use a new output directory to keep original files intact.

### Editing records

[Edit a title](examples/edit_title.py) or [read a save](examples/save.py).

Models are slotted dataclasses with ordinary mutable lists. A parsed model owns its data. Edits to nested records reach the parent immediately. Parsing materializes all records, so keep a `Decoded` handle when only the payload is needed. A copied Python `bytes` result stays valid independently of its source.

- Strings in game files are bytes. Decode them explicitly using the game's encoding. Save `Text16` and `Text32` expose both `.raw` and `.text`. Setting `.text` adds the trailing zero.
- After changing the length of strings in Game.dat, call `record.fix_up(decoded.was_encrypted)` before `record.dump(decoded.was_encrypted)`.
- Load a database and project separately. Pass `dat.proj_key` when loading the project. Use `dat.parse(project)`, then encode each output with its original handle using `dump_dat(dat.was_encrypted)` and `dump_project()`.
- `DataFile.from_decoded(decoded)` exposes the payload, prefix and ordered encoding steps for low-level edits. An empty list means plain encoding. `Cursor` and `Sink` support individual fields. Use `bytes(sink)` to obtain the written data.
- Use `fenriir.rpg.to_json(model)` and `from_json(type(model), text)` for Serde-compatible records. JSON follows the Rust representation of bytes as UTF-8 strings or numeric arrays. `rpg.command.command_info` returns the core's command listing as JSON.
- Rust functions that mutate byte buffers return the updated buffers in argument order, followed by any result values. A single output is returned directly. For example, `data, round_key = aes.ctr_xcrypt(data, round_key)`. Stateful RNG and cipher objects advance in place. Create a fresh ChaCha20 cipher to repeat the same keystream.
- Domain failures raise subclasses of `fenriir.error.FenriirError` with `.kind` and variant-specific fields. `GameError` also carries a path and chains the source exception. Argument and index errors use Python's built-in exceptions.

### Open protected files

[Derive a Pro key](examples/pro.py) from a carrier or [decode WolfX assets](examples/wolfx.py) with a game dictionary.

### Work with individual blocks

The [primitives example](examples/primitives.py) applies LZSS before Huffman coding and reverses the order when decoding. For a complete archive entry, use the archive reader instead.

See the [typed native signatures](fenriir/_native.pyi) and [editable records](fenriir/_models.py).

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
