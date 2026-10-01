// What the Rust tests cannot see: the JavaScript side of the bindings. They call the exported Rust
// functions directly, so they never cross wasm-bindgen's glue - which is where an argument is
// converted, a typed array is made, and an error becomes a thrown object. This goes through the
// built package, with nothing but the JS API: no game, no fixtures.
//
//     wasm-pack build --release --target nodejs --out-dir pkg-node
//     node --test tests/node.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import fenriir from "../pkg-node/fenriir_wasm.js";

const { Archive, Builder, DataFiles, Decoded, Dictionary, FileType, Generation, Rng, RngKind } = fenriir;
const text = (string) => new TextEncoder().encode(string);

/** Bytes that do not compress, since a Wolf-encrypted archive needs a body of some size. */
const noise = (length) => {
  let state = 0x12345678;
  return Uint8Array.from({ length }, () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state & 0xff;
  });
};

/** A map as the library parses one - small enough to write by hand. */
const aMap = () => ({
  is_utf8: false,
  legacy: false,
  version: 100,
  unknown2: 101,
  unknown3: "none",
  tileset_id: 2,
  width: 3,
  height: 2,
  layers: 3,
  tiles: Array.from({ length: 72 }, (_, i) => (i % 4 === 0 ? i / 4 : 0)),
  events: [
    {
      id: 7,
      name: "EV007",
      x: 1,
      y: 0,
      pages: [
        {
          unknown1: 0,
          graphic_name: "hero.png",
          graphic_direction: 2,
          graphic_frame: 1,
          graphic_opacity: 255,
          graphic_render_mode: 0,
          conditions: "\0".repeat(37),
          movement: "\0".repeat(4),
          flags: 0,
          route_flags: 0,
          route: [],
          commands: [
            {
              kind: { code: 101, name: "Message" },
              args: [0],
              string_args: ["hello"],
              indent: 0,
              terminator: 0,
              v35_unknown: "",
            },
          ],
          features: 0,
          shadow_graphic_num: 0,
          collision_width: 1,
          collision_height: 1,
        },
      ],
    },
  ],
});

test("a map written from a plain object parses back, is edited, and survives the archive", () => {
  const written = fenriir.dump(aMap(), FileType.Map);
  assert.ok(written instanceof Uint8Array);

  const builder = new Builder(Generation.V8);
  builder.setKey(text("glue"));
  builder.insert(text("MapData/000.mps"), written);
  const archive = Archive.withKey(builder.finish(), text("glue"));

  const [entry] = archive.entries();
  assert.equal(entry.pathLossy, "MapData/000.mps");
  assert.equal(fenriir.classify(entry.pathLossy), FileType.Map);
  assert.ok(entry.path instanceof Uint8Array);
  assert.ok(entry.times instanceof BigUint64Array && entry.times.length === 3);
  assert.ok(entry.pressSize === undefined || entry.pressSize < written.length);

  const decoded = new Decoded(archive.read(0), FileType.Map);
  assert.deepEqual(decoded.steps, []);
  assert.equal(decoded.projKey, undefined);
  assert.equal(decoded.wasEncrypted, false);

  const map = decoded.parse();
  assert.equal(map.events[0].name, "EV007");
  map.events[0].name = "renamed";
  const edited = decoded.encode(fenriir.dump(map, FileType.Map, { wasEncrypted: decoded.wasEncrypted }));
  assert.equal(fenriir.parse(edited, FileType.Map).events[0].name, "renamed");

  // The command helpers see through to what the page says.
  const [command] = decoded.commands();
  assert.deepEqual([command.event, command.page, command.kind, command.displayedText], [7, 0, "Message", ["hello"]]);

  // Untouched, it is the very same file.
  assert.deepEqual(decoded.encode(), archive.read(0));
  archive.free();
});

test("optional arguments may be left out, undefined or null", () => {
  const known = fenriir.keyFor(0x14b);
  const builder = new Builder(Generation.V8);
  builder.setKey(known.key);
  builder.setCryptVersion(0x14b);
  builder.insert(text("a.bin"), noise(2000));
  const bytes = builder.finish();
  for (const extraKeys of [undefined, null, []]) {
    assert.equal(new Archive(bytes, extraKeys).cryptVersion, 0x14b);
  }
  assert.equal(fenriir.detect(bytes).kind, "known");
  assert.equal(fenriir.detect(bytes, []).name, known.name);

  const object = aMap();
  for (const options of [undefined, null, {}]) {
    assert.ok(fenriir.dump(object, FileType.Map, options).length > 0);
  }
  assert.ok(fenriir.dump(object, FileType.Map).length > 0);
  assert.equal(fenriir.lzssEncode(text("aaaa")).length, fenriir.lzssEncode(text("aaaa"), undefined).length);
});

test("a failure is a FenriirError that is an Error, with a code", () => {
  let caught;
  try {
    new Archive(text("definitely not an archive"));
  } catch (error) {
    caught = error;
  }
  assert.ok(caught instanceof Error);
  assert.equal(caught.name, "FenriirError");
  assert.equal(caught.code, "DxaUndecryptable");
  assert.match(caught.message, /decrypt/i);

  assert.throws(() => fenriir.parse(text("nope"), FileType.Map), { name: "FenriirError", code: /^Wolf/ });
  assert.throws(() => fenriir.parse(text("nope"), FileType.DataBase), { code: "OutOfRange" }, "refused before it is decoded");
  assert.throws(() => fenriir.dump({}, FileType.Map), { code: "Model" });
  assert.throws(() => fenriir.dump(aMap(), FileType.Map, { wasEncripted: true }), { code: "Model" });
  assert.throws(() => fenriir.wolf2Encrypt(text("data"), new Uint8Array(2)), { code: "InvalidArgument" });
});

test("an enum that is not one of its values is refused", () => {
  assert.throws(() => new Decoded(new Uint8Array(0), 99));
  assert.throws(() => new Rng(7, 0));
});

test("a builder is consumed by finish, and sets what it is told", () => {
  const builder = new Builder(Generation.V8);
  builder.setKey(text("meta"));
  builder.insert(text("dir/file.txt"), text("content"));
  builder.setEntryMeta(text("dir/file.txt"), 32, BigUint64Array.of(1n << 60n, 2n, 3n));
  assert.equal(builder.replace(text("dir/file.txt"), text("CONTENT")), true);
  assert.equal(builder.replace(text("dir/none.txt"), text("x")), false);

  builder.setOptions({ press: false, huffmanEncodeKb: 7 });
  assert.equal(builder.getOptions().press, false);
  assert.equal(builder.getOptions().huffmanEncodeKb, 7);
  assert.equal(builder.getOptions().maxPress, fenriir.wolfOptions().maxPress);
  assert.throws(() => builder.setOptions({ presss: true }), { code: "Model" });
  assert.throws(() => builder.setEntryMeta(text("dir"), 1.5, BigUint64Array.of(1n, 2n, 3n)), { code: "InvalidArgument" });

  const archive = Archive.withKey(builder.finish(), text("meta"));
  assert.throws(() => builder.finish()); // gone
  const entry = archive.entry(0);
  assert.equal(entry.attributes, 32);
  assert.deepEqual(entry.times, BigUint64Array.of(1n << 60n, 2n, 3n), "a FILETIME does not fit a number");
  assert.deepEqual(archive.read(0), text("CONTENT"));
  assert.throws(() => archive.read(5), { code: "OutOfRange" });
});

test("sizes, hashes and generators come out as the types they are", () => {
  // Wolf's SHA-512 is not the standard one (which starts ddaf35a1 for "abc").
  const abc = fenriir.sha512(text("abc"));
  assert.ok(abc instanceof BigUint64Array && abc.length === 8);
  assert.equal(abc[0], 0x02793e148ba17d7en);
  assert.match(fenriir.sha512Digest(text("abc")), /^02793e148ba17d7e[0-9a-f]{112}$/);

  // The Microsoft CRT's rand() seeded with 1 starts 41, 18467, 6334.
  const rng = new Rng(RngKind.Msvc, 1);
  assert.deepEqual([rng.next(), rng.next(), rng.next()], [41, 18467, 6334]);
  assert.throws(() => new Rng(RngKind.Mt19937, 1).nextU8(), { code: "InvalidArgument" });

  assert.equal(fenriir.keyCreateV8(text("abc")).length, 7);
  assert.equal(fenriir.keyApply(fenriir.keyApply(text("round trip"), text("k"), 3), text("k"), 3).length, 10);
  assert.throws(() => fenriir.keyApply(text("x"), text("k"), -1), { code: "InvalidArgument" });
  assert.match(fenriir.version(), /^\d+\.\d+\.\d+/);
});

test("a game's files are gathered, paired and searched for .wolfx keys", () => {
  const files = new DataFiles();
  assert.equal(files.add("MapData/000.mps", fenriir.dump(aMap(), FileType.Map)), true);
  assert.equal(files.add("readme.txt", text("not a data file")), false);
  assert.equal(files.count, 1);
  assert.equal(files.name(0), "MapData/000.mps");
  assert.equal(files.fileType(0), FileType.Map);
  assert.equal(files.parse(0).events[0].id, 7);

  const dictionary = files.wolfxDictionary();
  assert.deepEqual(dictionary.counts(), { keys: 1, stringVariables: 0, stringValues: 0, intVariables: 0, intValues: 0 });

  const own = new Dictionary();
  own.addKey(text("key"));
  own.addString(258, text("abc"));
  own.addInt(42, 12345);
  own.addInt(42, 999);
  assert.equal(own.toObject().intValues["42"].length, 2);
  assert.deepEqual(own.toObject().stringValues["258"], ["abc"]);
  assert.throws(() => own.crack(text("WOLFX")), { code: "WolfxNotWolfx" });
});
