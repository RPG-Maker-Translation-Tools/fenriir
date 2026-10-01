// The round trip through the wasm API over real games, all in memory: archive -> decoded file ->
// object -> bytes -> encoded file -> builder -> archive, and the same bytes come back.
//
//     wasm-pack build --release --target nodejs --out-dir pkg-node
//     FENRIIR_TEST_GAME=<games> node --test tests/real_game.cjs
//
// `FENRIIR_TEST_GAME` is a folder holding games at any depth, or several of them separated the way
// `PATH` is. Every `.wolf` file under it is a game's archive, and a game that ships none (its data
// sits loose beside `Game.exe`) has its data files checked off the disk. Nothing is compared against
// stored hashes: each file is its own reference. Without the variable the test is skipped.

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { test } = require("node:test");
const {
  Archive,
  Decoded,
  FileType,
  classify,
  dump,
  dumpDatabaseDat,
  dumpDatabaseProject,
  isCarrier,
  proDxarcKey,
  projectName,
} = require("../pkg-node/fenriir_wasm.js");

const games = process.env.FENRIIR_TEST_GAME;

function* archives(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* archives(file);
    else if (entry.name.toLowerCase().endsWith(".wolf")) yield file;
  }
}

/** The folders under `dir` that hold a game's executable and no archive: their data files are loose. */
function* looseGames(dir) {
  const children = fs.readdirSync(dir, { withFileTypes: true });
  if (children.some((child) => child.isFile() && /^game(pro)?\.exe$/i.test(child.name)) && archives(dir).next().done) {
    yield dir;
    return;
  }
  for (const child of children) if (child.isDirectory()) yield* looseGames(path.join(dir, child.name));
}

/** Every file under `dir`, named as an archive would name it: relative, with `/`. */
function* filesUnder(dir, prefix = "") {
  for (const child of fs.readdirSync(dir, { withFileTypes: true })) {
    const name = prefix + child.name;
    if (child.isDirectory()) yield* filesUnder(path.join(dir, child.name), name + "/");
    else yield name;
  }
}

const same = (a, b) => Buffer.compare(a, b) === 0;
const slash = (name) => name.toLowerCase().split("\\").join("/");

/** Whether every byte `got` differs in sits in the padding after a stored file, which the old packer
 * left uninitialised: the one place a repack may differ. */
function onlyPaddingDiffers(archive, want, got) {
  if (want.length !== got.length) return false;
  const gaps = archive.entries().map((entry) => {
    const end = archive.dataStart + entry.dataAddress + (entry.huffSize ?? entry.pressSize ?? entry.size);
    return [end, Math.ceil(end / 4) * 4];
  });
  return want.every((byte, at) => byte === got[at] || gaps.some(([from, to]) => at >= from && at < to));
}

/** A game's data files, each through an object and back; returns what to put in its archive.
 * `entries` are the files as `archive.entries()` lists them, and `read(index)` their contents. */
function checkFiles(entries, read) {
  const byName = new Map(entries.map((entry, index) => [slash(entry.pathLossy), index]));
  const replacements = [];

  for (const [index, entry] of entries.entries()) {
    const type = classify(entry.pathLossy);
    if (type === undefined || type === FileType.Project || type === FileType.TileSetData) continue;
    const plain = read(index);

    if (type === FileType.DataBase) {
      const projectIndex = byName.get(slash(projectName(entry.pathLossy)));
      assert.notEqual(projectIndex, undefined, `${entry.pathLossy}: no .project beside it`);
      const projectPlain = read(projectIndex);

      const dat = new Decoded(plain, type);
      const project = new Decoded(projectPlain, FileType.Project, dat.projKey);
      const object = Decoded.parseDatabase(dat, project);
      const options = { wasEncrypted: dat.wasEncrypted };

      const datBytes = dumpDatabaseDat(object, options);
      const projectBytes = dumpDatabaseProject(object, options);
      assert.ok(same(datBytes, dat.payload), `${entry.pathLossy}: the object does not dump to the decoded .dat`);
      assert.ok(same(projectBytes, project.payload), `${entry.pathLossy}: the object does not dump to the decoded .project`);
      assert.ok(same(dat.encode(datBytes), plain), `${entry.pathLossy}: the .dat does not re-encode`);
      assert.ok(same(project.encode(projectBytes), projectPlain), `${entry.pathLossy}: the .project does not re-encode`);
      dat.free();
      project.free();
      continue;
    }

    const decoded = new Decoded(plain, type);
    const written = dump(decoded.parse(), type, { wasEncrypted: decoded.wasEncrypted });
    assert.ok(same(written, decoded.payload), `${entry.pathLossy}: the object does not dump to the decoded bytes`);

    const encoded = decoded.encode(written);
    assert.ok(same(encoded, plain), `${entry.pathLossy}: the object does not re-encode to what was read`);
    if (type === FileType.Map || type === FileType.CommonEvent) decoded.commands();
    replacements.push([entry.path, encoded]);
    decoded.free();
  }
  return replacements;
}

function proKeyForDir(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const file = path.join(dir, entry.name);
    if (!isCarrier(file)) continue;
    const recovered = proDxarcKey(new Uint8Array(fs.readFileSync(file)));
    if (!recovered.proKey) return recovered.key;
    const buf = new Uint8Array(recovered.key.length + 1 + recovered.proKey.length);
    buf.set(recovered.key);
    buf[recovered.key.length] = 0;
    buf.set(recovered.proKey, recovered.key.length + 1);
    return buf;
  }
  return undefined;
}

test("every game under FENRIIR_TEST_GAME round trips through the wasm API", { skip: !games }, () => {
  for (const folder of games.split(path.delimiter)) {
    for (const game of looseGames(folder)) {
      const files = [...filesUnder(game)].map((name) => ({ pathLossy: name, path: Buffer.from(name) }));
      checkFiles(files, (index) => new Uint8Array(fs.readFileSync(path.join(game, files[index].pathLossy))));
    }

    const proKeys = new Map();
    for (const file of archives(folder)) {
      if (isCarrier(file)) continue;
      const dir = path.dirname(file);
      if (!proKeys.has(dir)) proKeys.set(dir, proKeyForDir(dir));
      const extraKey = proKeys.get(dir);

      const bytes = new Uint8Array(fs.readFileSync(file));
      const archive = new Archive(bytes.slice(), extraKey ? [extraKey] : undefined);
      const replacements = checkFiles(archive.entries(), (index) => archive.read(index));

      const plain = archive.rebuild().finish();
      assert.ok(same(plain, bytes) || onlyPaddingDiffers(archive, bytes, plain), `${file}: an unchanged archive repacks to different bytes`);

      const builder = archive.rebuild();
      for (const [name, data] of replacements) assert.ok(builder.replace(name, data));
      assert.ok(same(builder.finish(), plain), `${file}: repacked with its files from objects, it differs from the plain repack`);
      archive.free();
    }
  }
});
