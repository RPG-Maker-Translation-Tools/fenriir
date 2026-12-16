# fenriir-wasm

WebAssembly bindings for [`fenriir`](..).

## Installation

For browsers, extract `fenriir-wasm.tar.gz` from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases/latest) into `wasm/pkg/`. To build either target from the repository root, use [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).

```sh
wasm-pack build wasm --release --target web
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

Serve the web build over HTTP and await its default initializer once before calling the API. The Node.js build initializes on import.

## Usage

- [Browser](examples/index.html) - Rename the first map event and repack the archive. Run `python -m http.server --bind 127.0.0.1 --directory wasm` and open [the example](http://127.0.0.1:8000/examples/).
- [Node.js](examples/basic.mjs) - Rename the first map event and repack the archive. Run `node wasm/examples/basic.mjs Data.wolf edited.wolf`.

See the [examples](examples/README.md) and [tests](tests/README.md) for commands and required inputs.

### Read and rebuild archives

Read entries by index. Use the original byte path for replacements, since `pathLossy` can lose characters.

```js
const archive = new api.Archive(bytes);
try {
    for (const entry of archive.entries()) console.log(entry.pathLossy);
} finally {
    archive.free();
}
```

`archive.rebuild()` creates a builder. Its `finish()` consumes it and returns the rebuilt bytes. Catch `FenriirError` by its `code` instead of parsing the message.

### Inspect a game and edit records

Supply the archive bytes to `Archive` and collect game records in `DataFiles`. [Inspect the game](examples/inspect.mjs) before [replacing an entry](examples/repack.mjs).

Keep the `Decoded` object to restore the original encoding. For saves, edit the object returned by `parseSave` and pass it to `dumpSave`. See [editing the title](examples/edit_title.mjs) and [reading a save](examples/save.mjs).

### Open protected files

Use `proDxarcKey` with a [Pro carrier](examples/pro.mjs). [WolfX assets](examples/wolfx.mjs) use a dictionary built from game data.

### Work with individual blocks

The [primitives example](examples/primitives.mjs) applies LZSS before Huffman coding and reverses the order when decoding. For a complete archive entry, use the archive reader instead.

The API is documented on its declarations in the generated `fenriir_wasm.d.ts`.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
