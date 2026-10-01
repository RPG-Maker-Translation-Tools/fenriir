# fenriir-wasm

WebAssembly bindings for [`fenriir`](..).

## Installation

For browsers, extract `fenriir-wasm.tar.gz` from [Releases](https://github.com/RPG-Maker-Translation-Tools/fenriir/releases/latest) into `wasm/pkg/`. To build either target from the repository root, use [wasm-pack](https://github.com/wasm-bindgen/wasm-pack).

```sh
wasm-pack build wasm --release --target web
wasm-pack build wasm --release --target nodejs --out-dir pkg-node
```

Serve the web build over HTTP and await its default initializer once before calling the API. The Node.js build initializes on import.

## Getting started

- [Browser](examples/index.html) - Rename the first map event and repack the archive. Run `python -m http.server --bind 127.0.0.1 --directory wasm` and open [the example](http://127.0.0.1:8000/examples/).
- [Node.js](examples/roundtrip.cjs) - Rename the first event on each map. Omit the last two arguments for an unchanged round trip. Run `node wasm/examples/roundtrip.cjs Data.wolf edited.wolf "" Opening`.

## API

`version()` returns the library version. Failures throw a `FenriirError` with an `ErrorCode` in `code`. Binary inputs accept `Uint8Array` or number arrays.

### Archives

- `detect(input, extra_keys?)` returns `Detected`. `detectCryptVersion`, `knownKeys` and `keyFor` identify the encryption version and matching `KnownKey`, if available.
- Open `new Archive(bytes, extra_keys?)` or `Archive.withKey(bytes, key)`. Inspect `generation`, `version`, `cryptVersion`, `charCodeFormat`, `dataStart`, `keyName`, `key` and `entryCount`. `entries()` and `entry(index)` provide `EntryInfo` records. `read(index)` and `readRaw(index)` return decoded and raw bytes respectively.
- Start with `archive.rebuild()` or `new Builder(generation)` using a `Generation` value. `wolfOptions()` supplies `EncodeOptions` defaults. Use `getOptions`, `setOptions`, `setKey` and `setCryptVersion` to configure output. `insert(path, data)` adds a file, `replace(path, data)` reports whether it replaced one, and `setEntryMeta` sets attributes and times. `finish()` consumes the builder and returns archive bytes.

### Data files

- `classify(name)` returns a `FileType` or `undefined`. `projectName` and `projectKey` locate the paired project and its optional key. `magic` returns the file signature.
- `decode(bytes, file_type, proj_key?)` returns the payload. `new Decoded(bytes, file_type, proj_key?)` also preserves `prefix`, `payload`, `fileType`, `isUtf8`, `projKey`, `wasEncrypted` and the `DecodeStep` list in `steps`. Use `parse()` for the model, `commands()` for `CommandInfo` records, `commandKindName` for labels and `encode(payload?)` to restore the file wrapper. Command `Text` values are strings for valid UTF-8 and byte arrays otherwise.
- `parse` and `dump` convert between bytes and a model. Use `parseDatabase(dat, project)` for a pair of byte arrays or `Decoded.parseDatabase` for decoded handles. `dumpDatabaseDat` and `dumpDatabaseProject` write each half. `DumpOptions` controls serialization.
- Populate `new DataFiles()` with `add` or `addArchive`. Inspect `count` and use `name`, `fileType`, `raw`, `decode` and `parse` by index. `wolfxDictionary()` collects dictionary data.

### WolfX and Pro

`new Dictionary()` accepts `addFile`, `addKey`, `addString` and `addInt`. `counts()` returns `DictionaryCounts` and `toObject()` returns a `DictionaryObject`. `crack` and `wolfxDecrypt` return a `Cracked` result with `payload`, `dataOffset`, `key`, `magicStr` and `magicInt`. Lower-level helpers include `wolfxFnv1`, `wolfxStaticBlob`, `wolfxDecryptBlob`, `wolfxDataOffset` and `wolfxValidateChecksum`.

`isCarrier`, `proDxarcKey`, `proProtectionKey` and `proValidateProtectionKey` inspect carriers and keys. `ProArchiveKey` and `ProtectionKey` include the `ProVersion`. `proUnprotectV1Dat` takes an `UnprotectKind` and returns `Unprotected` data with a seed for `proUnprotectV1Project`. For 3.5 use `proUnprotectV35Dat` and `proUnprotectV35Project`. `proGameDatUpdateSize` updates the stored size.

### Byte operations

- `lzssEncode`, `lzssDecode`, `lzssDecodedSize`, `huffmanEncode`, `huffmanDecode` and `huffmanDecodedSize` transform or size compressed data. `lz4CompressBound` bounds the output of `lz4Compress`.
- `keyCreateV5`, `keyCreateV8` and `keyApply` handle archive keys. `wolf2Encrypt` and `wolf2Decrypt` transform seeded data.
- `crc32` returns a checksum. `sha512` and `sha512Digest` return words and text for Wolf's modified SHA-512 algorithm.
- `genMtSeed` derives a seed. `new Rng(kind, seed)` selects a `RngKind`. `next()` advances it. `nextU8()` and `nextShr12()` require the MSVC generator.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
