// The whole round trip, through the wasm API: open an archive, decode every data file in it, turn it
// into an object and back, put the encryption and compression back on, and repack the archive - then
// check that with nothing edited you get the very same bytes back.
//
// One deviation is known and expected: an archive made by an old (pre-3.x) packer repacks
// identically except for a byte in its alignment padding, which that packer left uninitialised.
//
//     node roundtrip.cjs <in.wolf> <out.wolf> [archive key] [event name]
//
// The key is only needed for an archive that is not keyed with one of Wolf's own. Build the package
// first: `wasm-pack build --release --target nodejs --out-dir pkg-node` (see ../README.md).
//
// Supply a name to rename the first event on each map.

const fs = require("node:fs");
const { Archive, Decoded, FileType, classify, dump } = require("../pkg-node/fenriir_wasm.js");

const [input, output, key, name] = process.argv.slice(2);
if (!output) {
  console.error("usage: node roundtrip.cjs <in.wolf> <out.wolf> [archive key] [event name]");
  process.exit(2);
}

const bytes = fs.readFileSync(input);
const extraKeys = key ? [new TextEncoder().encode(key)] : undefined;
const archive = new Archive(new Uint8Array(bytes), extraKeys);
console.log(
  `${archive.entryCount} entries, generation ${archive.generation}, crypt version 0x${archive.cryptVersion.toString(16).toUpperCase()}`,
);

const builder = archive.rebuild();
const same = (a, b) => Buffer.compare(a, b) === 0;

let files = 0;
let identical = 0;
for (const [index, entry] of archive.entries().entries()) {
  const type = classify(entry.pathLossy);
  // A database needs both halves - see DataFiles.parse.
  if (type !== FileType.Map && type !== FileType.CommonEvent && type !== FileType.GameDat) continue;

  // `read` drops Wolf's anti-extraction notice; `builder.replace` puts it back.
  const plain = archive.read(index);

  const decoded = new Decoded(plain, type);
  const object = decoded.parse();
  if (name && type === FileType.Map && object.events.length) object.events[0].name = name;
  const payload = dump(object, type, { wasEncrypted: decoded.wasEncrypted });

  // Put the original encryption and compression back, and the file back in the archive.
  const encoded = decoded.encode(payload);
  decoded.free();

  files += 1;
  if (same(encoded, plain)) {
    identical += 1;
  } else {
    console.log(
      `${entry.pathLossy} re-encoded to different bytes (${plain.length} -> ${encoded.length})`,
    );
  }
  builder.replace(entry.path, encoded);
}
console.log(`${files} data files round-tripped, ${identical} byte-identical`);

// `finish` consumes the builder.
const repacked = builder.finish();
console.log(
  `repacked archive is ${same(repacked, bytes) ? "byte-identical to" : "different from"} the input (${repacked.length} vs ${bytes.length} bytes)`,
);
fs.writeFileSync(output, repacked, { flag: "wx" });
archive.free();
