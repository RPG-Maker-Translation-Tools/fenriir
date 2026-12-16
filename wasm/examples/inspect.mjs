// Parse the data files of an archive and summarise them.
import { readFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source] = process.argv.slice(2);
if (!source) throw new Error("Usage: node inspect.mjs <Data.wolf>");

const files = new api.DataFiles();
try {
  const archive = new api.Archive(await readFile(source));
  try {
    files.addArchive(archive);
  } finally {
    archive.free();
  }

  let maps = 0;
  let events = 0;
  let commands = 0;
  for (let index = 0; index < files.count; index++) {
    const type = files.fileType(index);
    // A .project is read through its .dat, and tilesets have no model.
    if (type === api.FileType.Project || type === api.FileType.TileSetData) continue;
    const model = files.parse(index);
    if (type === api.FileType.Map) {
      maps++;
      events += model.events.length;
      for (const event of model.events) for (const page of event.pages) commands += page.commands.length;
    } else if (type === api.FileType.CommonEvent) {
      for (const event of model.events) commands += event.commands.length;
    }
    console.log(`${files.name(index)}: parsed`);
  }

  const dictionary = files.wolfxDictionary();
  try {
    const counts = dictionary.counts();
    console.log(`wolfx dictionary: ${counts.keys} keys, ${counts.stringVariables} string variables, ${counts.intVariables} int variables`);
  } finally {
    dictionary.free();
  }
  console.log(`${maps} maps, ${events} events, ${commands} commands`);
} finally {
  files.free();
}
