# fenriir

Python bindings for [fenriir](../README.md).

## Installation

Download the wheel for your platform (`fenriir-<version>-cp310-abi3-<platform>.whl`) from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases/latest) with `python -m pip install path/to/file.whl`. Wheels support standard GIL-enabled CPython 3.10+ on x86-64 Windows, Linux with glibc 2.28+ or Linux with musl 1.2+.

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

Archive paths retain their original encoding. Entries keep the archive alive. `Archive.open` detects the key unless you supply one.

Assign edited snapshots back to `builder.options` and `builder.root`. Prefer path operations for individual changes to avoid copying the tree. `finish()` consumes the builder even on failure.

Use a new output directory when extracting a game to keep the originals intact.

### Editing records

[Edit a title](examples/edit_title.py) or [read a save](examples/save.py).

Nested edits to parsed records take effect immediately. Decode byte strings with the game's encoding. Save strings expose both `.raw` and `.text`. Setting `.text` adds the trailing zero.

Keep the original `Decoded` handle to restore the encoding. After changing string lengths in Game.dat, call `record.fix_up(decoded.was_encrypted)` before dumping. For a database and project pair, load the project with `dat.proj_key` and encode each file with its own handle.

Domain failures raise `FenriirError` subclasses with a `.kind` and variant-specific fields. `GameError` also carries the path and chains the underlying exception.

### Open protected files

[Derive a Pro key](examples/pro.py) from a carrier or [decode WolfX assets](examples/wolfx.py) with a game dictionary.

See the [typed package](bindings/fenriir/) and [native declarations](bindings/fenriir/_native.pyi) for the full API.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
