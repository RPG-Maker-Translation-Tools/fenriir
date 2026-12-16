// Harvest a dictionary from a game's event scripts and crack one .wolfx asset with it.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source, asset, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node wolfx.mjs <Data.wolf> <asset.wolfx> <output>");

const files = new api.DataFiles();
try {
  const archive = new api.Archive(await readFile(source));
  try {
    files.addArchive(archive);
  } finally {
    archive.free();
  }
  // The key is guessed from values the game's own event scripts use.
  const dictionary = files.wolfxDictionary();
  try {
    const cracked = dictionary.crack(await readFile(asset));
    try {
      await writeFile(output, cracked.payload, { flag: "wx" });
    } finally {
      cracked.free();
    }
  } finally {
    dictionary.free();
  }
} finally {
  files.free();
}
