# Developer tools

These check the DXA packer against DxLib. Run from the repository root.

## `pack_fixtures`

Writes the archives this crate's packer produces (`fixtures/pack_v{5,6,8}.bin`) so DxLib can check them with `verify_pack.cpp`. For DXA v5 this is the only verification available: DxLib's own v5 encoder crashes in a 64-bit Unicode build. `tests/dxa_archive_encode.rs` holds the packer to still producing exactly the committed bytes.

```bash
cargo run --release --example pack_fixtures
lua tools/dxlib-vectors/build.lua <UberWolf checkout>   # regenerates the manifests
```

[`pack_fixtures.c`](pack_fixtures.c) and [`pack_fixtures.mjs`](pack_fixtures.mjs) pack the same tree through the C and WASM bindings into the directory given as their argument. CI compares their output with the fixtures.
