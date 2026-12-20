// A JSON manifest of an archive, with Game.dat spliced in. Entry path bytes are written as Latin-1 code points.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source, output] = process.argv.slice(2);
if (!source) throw new Error("Usage: node to_json.mjs <Data.wolf> [out.json]");

const latin1 = (bytes) => Buffer.from(bytes).toString("latin1");
const archive = new api.Archive(await readFile(source));
try {
  let gameDat = null;
  const entries = archive.entries().map((entry, id) => {
    const path = latin1(entry.path);
    if (!gameDat && /(?:^|[\\/])game\.dat$/i.test(path)) {
      gameDat = api.parse(archive.read(id), api.FileType.GameDat);
    }
    return { id, path, size: entry.size };
  });

  const manifest = { key: latin1(archive.key), entryCount: entries.length, entries, gameDat };
  const text = JSON.stringify(manifest, (_, value) => (value instanceof Uint8Array ? [...value] : value), 2);
  if (output) await writeFile(output, text);
  else console.log(text);
} finally {
  archive.free();
}
