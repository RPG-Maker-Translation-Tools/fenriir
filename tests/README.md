# Tests

Run from the repository root. Only `real_game` needs a game.

```sh
cargo test -p fenriir --all-features
```

Add `--test <name>` to run one suite.

| Suite | What it checks |
| --- | --- |
| [`dxa`](dxa.rs) | Codecs and key derivation against DxLib's own output in [`fixtures/`](../fixtures/). |
| [`dxa_archives`](dxa_archives.rs) | Reading DxLib-built v6 and v8 archives against its manifests. |
| [`dxa_encode`](dxa_encode.rs) | Encoders are byte-identical to DxLib. |
| [`dxa_archive_encode`](dxa_archive_encode.rs) | Whole-archive packing is byte-identical to DxLib. |
| [`crypt`](crypt.rs) | Wolf's ciphers invert themselves however the data is cut. |
| [`encoders`](encoders.rs) | Every `encrypt` is the exact inverse of its `decrypt`. |
| [`rng`](rng.rs) | The MSVC and MT19937 generators against their references. |
| [`writers`](writers.rs) | What a `Sink` writes, a `Cursor` reads back, quirks included. |
| [`synthetic`](synthetic.rs) | Regressions first found on real games, rebuilt in code. |
| [`malformed`](malformed.rs) | Fuzzing finds: hostile input is an error. |
| [`serde_tier`](serde_tier.rs) | UTF-8 text serializes as strings, other bytes as numbers. Needs `serde`. |
| [`game`](game.rs) | What counts as a game and a data file. |
| [`pro`](pro.rs) | Wolf Pro key recovery and unprotect. |
| [`wolfx`](wolfx.rs) | The `.wolfx` cracker's verifiable parts and failures. |
| [`real_game`](real_game.rs) | Byte-exact round trip of real games. |

`real_game` reads `FENRIIR_TEST_GAME`: a game folder, a folder holding games at any depth, or several of either separated the way `PATH` is. Without it the test is skipped.

```sh
FENRIIR_TEST_GAME="/path/to/games" cargo test --release --test real_game -- --nocapture
```
