# Python tests

[Install the wheel](../README.md#installation) and run from the repository root.

```sh
python -m unittest discover -s python/tests -v
```

- [test_bindings.py](test_bindings.py) checks archives, data records, saves and errors. It also runs examples against a temporary game built from the fuzz seeds. Use `-k test_examples` to select that smoke test.
- [test_api.py](test_api.py) checks the installed names against the reviewed [API inventory](api.json). A `skip` list names members the binding leaves out or covers with Python built-ins.

After a public API change, compare the Rust declarations with the inventory using [api.py](api.py) and nightly Rust.

```sh
cargo +nightly rustdoc --locked -p fenriir --lib --all-features -- -Z unstable-options --output-format json
python python/tests/api.py target/doc/fenriir.json
```
