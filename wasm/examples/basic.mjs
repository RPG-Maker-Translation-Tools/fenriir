// Rename the first event of the first map that has one, and repack the archive.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node basic.mjs Data.wolf edited.wolf");

const archive = new api.Archive(await readFile(source));
let builder = archive.rebuild();
let renamed = false;

try {
  for (const [index, entry] of archive.entries().entries()) {
    if (api.classify(entry.pathLossy) !== api.FileType.Map) continue;
    const decoded = new api.Decoded(archive.read(index), api.FileType.Map);
    try {
      const map = decoded.parse();
      if (!map.events.length) continue;
      map.events[0].name = "Opening";
      const payload = api.dump(map, api.FileType.Map, {
        wasEncrypted: decoded.wasEncrypted,
      });
      // Put the original encryption and compression back.
      renamed = builder.replace(entry.path, decoded.encode(payload));
      break;
    } finally {
      decoded.free();
    }
  }

  if (!renamed) throw new Error("No map events found");
  const ready = builder;
  builder = null; // finish() consumes the builder even if it throws.
  await writeFile(output, ready.finish(), { flag: "wx" });
} finally {
  builder?.free();
  archive.free();
}
