# WebAssembly tests

Run from the repository root. No game is needed.

```sh
wasm-pack test --node wasm --all-features
wasm-pack test --headless --chrome wasm --all-features
```

| Suite | What it checks |
| --- | --- |
| [`archive.rs`](archive.rs) | Opening, reading, repacking, building archives and detecting keys. |
| [`data.rs`](data.rs) | Decoding data files, parsing and dumping objects, restoring encryption and compression. |
| [`game.rs`](game.rs) | Data files in memory: names, gathering, database pairs and the `.wolfx` dictionary. |
| [`primitives.rs`](primitives.rs) | Codecs and key derivation against DxLib and LZ4 vectors, generators against their standards. |
| [`pro_wolfx.rs`](pro_wolfx.rs) | Wolf Pro and `.wolfx` functions match the library, including failures. |
| [`browser.rs`](browser.rs) | The JavaScript objects a web page receives. |
| [`node.mjs`](node.mjs) | The generated package from JavaScript. |
| [`real_game.cjs`](real_game.cjs) | The round trip over real games named by `FENRIIR_TEST_GAME`. |

`node.mjs` runs against the built package.

```sh
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
node --test wasm/tests/node.mjs
```

`real_game.cjs` runs against the same package.

```sh
FENRIIR_TEST_GAME=<games> node --test wasm/tests/real_game.cjs
```

[`common/mod.rs`](common/mod.rs) holds the models the suites share.
