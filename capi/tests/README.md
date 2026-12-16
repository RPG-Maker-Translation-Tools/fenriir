# C API tests

Run from the repository root.

```sh
cargo test -p fenriir-capi --all-features
```

| Suite | What it checks |
| --- | --- |
| [`smoke.rs`](smoke.rs) | The API called the way C calls it, ownership included. Worth running under Miri or a sanitizer. |
| [`roundtrip.rs`](roundtrip.rs) | Archive to JSON and back to the same bytes. |
| [`real_game.rs`](real_game.rs) | The round trip over real games named by `FENRIIR_TEST_GAME`, skipped without it. |
| [`game.rs`](game.rs) | A game folder: opening, reading, extracting, Wolf Pro. |
| [`primitives.rs`](primitives.rs) | Codecs, key derivation, generators and Wolf's ciphers. |
| [`pro_wolfx.rs`](pro_wolfx.rs) | Wolf Pro and `.wolfx`, matching the library. No real Pro files are bundled. |
| [`error_codes.rs`](error_codes.rs) | Error codes are dense and all named. |

[`common/mod.rs`](common/mod.rs) holds shared models. [`c_api.c`](c_api.c) checks the header from C.

```sh
cargo build --release -p fenriir-capi
cbindgen --config capi/cbindgen.toml --crate fenriir-capi --output target/capi/fenriir/fenriir.h
cc -std=c11 -Itarget/capi capi/tests/c_api.c target/release/libfenriir.a -lpthread -ldl -lm -o target/capi/c_api
target/capi/c_api
```
