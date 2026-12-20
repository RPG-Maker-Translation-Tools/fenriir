// Replace one file of an archive and repack it.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source, entry, replacement, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node repack.mjs <Data.wolf> <entry path> <file> <edited.wolf>");

const archive = new api.Archive(await readFile(source));
const builder = archive.rebuild();
archive.free();
// Refuse to produce an unchanged archive if the game uses a different path.
if (!builder.replace(new TextEncoder().encode(entry), await readFile(replacement))) {
  throw new Error(`${entry} is missing from the archive`);
}
await writeFile(output, builder.finish(), { flag: "wx" });
