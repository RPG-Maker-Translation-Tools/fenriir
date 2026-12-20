// Byte-exact round-trip check over real games: every data file is parsed, written back, re-encrypted and
// compared, and every archive is repacked and compared. Saves are written back from their objects.
import { readFile, readdir, stat } from "node:fs/promises";
import { join, relative } from "node:path";
import api from "../pkg-node/fenriir_wasm.js";

const games = process.argv.slice(2);
if (!games.length)
  throw new Error("Usage: node fixture_check.mjs <game dir>...");

const same = (left, right) => Buffer.compare(left, right) === 0;

// Whether every differing byte sits in the padding DxLib's packer leaves uninitialised after a stored file.
function onlyPaddingDiffers(archive, want, got) {
  if (want.length !== got.length) return false;
  const gaps = archive.entries().map((entry) => {
    const end =
      archive.dataStart +
      entry.dataAddress +
      (entry.huffSize ?? entry.pressSize ?? entry.size);
    return [end, Math.ceil(end / 4) * 4];
  });
  return want.every(
    (byte, at) =>
      byte === got[at] || gaps.some(([from, to]) => at >= from && at < to),
  );
}

// The database halves come back together, so both are compared under the `.dat`.
function roundTrips(files, index, type) {
  const decoded = files.decode(index);
  try {
    const options = { wasEncrypted: decoded.wasEncrypted };
    const value = files.parse(index);
    if (type !== api.FileType.DataBase)
      return same(
        decoded.encode(api.dump(value, type, options)),
        files.raw(index),
      );

    const wanted = api.projectName(files.name(index)).toLowerCase();
    let at = 0;
    while (at < files.count && files.name(at).toLowerCase() !== wanted) at++;
    if (at === files.count) return false;
    const project = files.decode(at);
    try {
      return (
        same(
          decoded.encode(api.dumpDatabaseDat(value, options)),
          files.raw(index),
        ) &&
        same(
          project.encode(api.dumpDatabaseProject(value, options)),
          files.raw(at),
        )
      );
    } finally {
      project.free();
    }
  } finally {
    decoded.free();
  }
}

async function checkGame(game) {
  const data = join(game, "Data");
  const root = await readdir(data).then(
    () => data,
    () => game,
  );
  const paths = (await readdir(root, { recursive: true, withFileTypes: true }))
    .filter((entry) => entry.isFile())
    .map((entry) => join(entry.parentPath, entry.name))
    .sort();
  // A game may keep one archive beside its executable instead of inside `Data/`.
  const beside = join(game, "Data.wolf");
  if (root !== game && (await stat(beside).catch(() => null)))
    paths.push(beside);

  // A Pro game's archives open only under the key its carrier yields.
  let proKey;
  const carrier = paths.find((path) => api.isCarrier(path));
  if (carrier) {
    try {
      const { key, proKey: extra } = api.proDxarcKey(await readFile(carrier));
      proKey = extra ? Uint8Array.of(...key, 0, ...extra) : key;
    } catch {
      // Not a Pro game.
    }
  }

  const files = new api.DataFiles();
  const archives = [];
  try {
    for (const path of paths) {
      if (api.isCarrier(path)) continue;
      if (!path.toLowerCase().endsWith(".wolf")) continue;
      const bytes = await readFile(path);
      let archive;
      try {
        archive = new api.Archive(bytes);
      } catch (error) {
        if (!proKey || error?.code !== "DxaUndecryptable") throw error;
        archive = api.Archive.withKey(bytes, proKey);
      }
      archives.push({ path, bytes, archive });
      files.addArchive(archive, path);
    }
    for (const path of paths) {
      const name = relative(root, path).replaceAll("\\", "/");
      if (api.classify(name) !== undefined)
        files.add(name, await readFile(path));
    }

    let checked = 0;
    let failed = 0;
    for (let index = 0; index < files.count; index++) {
      const type = files.fileType(index);
      // A .project is checked alongside its .dat, and tilesets have no model.
      if (type === api.FileType.Project || type === api.FileType.TileSetData)
        continue;
      checked++;
      let ok = false;
      try {
        ok = roundTrips(files, index, type);
      } catch (error) {
        console.log(error.message);
      }
      if (!ok) {
        console.log(`MISMATCH ${files.name(index)}`);
        failed++;
      }
    }
    console.log(`${checked} files checked, ${failed} mismatched`);
    // A game that yields nothing to check proves nothing.
    if (!checked) failed++;

    for (const { path, bytes, archive } of archives) {
      const ok = onlyPaddingDiffers(archive, bytes, archive.rebuild().finish());
      console.log(`${ok ? "repacked" : "MISMATCH"} ${path}`);
      if (!ok) failed++;
    }
    return failed + (await checkSaves(join(game, "Save")));
  } finally {
    for (const { archive } of archives) archive.free();
    files.free();
  }
}

// Only the older generation is byte-exact by promise, so a newer one has to read back the same. Saves the
// bindings do not read are skipped.
async function checkSaves(folder) {
  let failed = 0;
  for (const name of await readdir(folder).catch(() => [])) {
    if (!name.toLowerCase().endsWith(".sav")) continue;
    const bytes = await readFile(join(folder, name));
    let save;
    try {
      save = api.parseSave(bytes);
    } catch (error) {
      console.log(`skipped ${name}: ${error.message}`);
      continue;
    }
    const written = api.dumpSave(save);
    const ok =
      same(written, bytes) ||
      (save.generation === "Compressed" &&
        same(api.dumpSave(api.parseSave(written)), written));
    console.log(`${ok ? "save" : "MISMATCH"} ${name}`);
    if (!ok) failed++;
  }
  return failed;
}

let failed = 0;
for (const game of games) {
  console.log(`== ${game}`);
  failed += await checkGame(game);
}
process.exitCode = failed ? 1 : 0;
