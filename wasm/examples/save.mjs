// Read one save, check it writes back, and print the game's variable database by name. The names come from the
// archive holding `BasicData/CDataBase`; text that is not UTF-8 is decoded as Shift-JIS.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [path, source, payloadOut] = process.argv.slice(2);
if (!path) throw new Error("Usage: node save.mjs <file.sav> [BasicData.wolf] [payload out]");

const bytes = await readFile(path);
const payload = api.savePayload(bytes);
console.log(`${path}\n  payload ${payload.length} bytes`);

const save = api.parseSave(bytes);
const decoder = new TextDecoder(save.header[6] === 0x55 ? "utf-8" : "shift_jis");
// A string, or the list of bytes that stands for text which is not UTF-8, without the NUL that ends it.
const text = (value) =>
  (typeof value === "string" ? value : decoder.decode(Uint8Array.from(value))).replace(/\0.*$/s, "");

console.log(`  ${save.generation} generation, file version 0x${save.version.toString(16)}, title ${text(save.name)}`);
console.log(`  round trip: bytes ${Buffer.compare(api.dumpSave(save), bytes) === 0 ? "yes" : "NO"}`);
console.log(`  ${save.variables.types.length} variable types`);

// The serialized Text32 field includes its trailing NUL.
save.part1.name = "Opening\0";
if (text(api.parseSave(api.dumpSave(save)).part1.name) !== "Opening") throw new Error("Save edit lost");

if (source) {
  const files = new api.DataFiles();
  let database;
  try {
    const archive = new api.Archive(await readFile(source));
    try {
      files.addArchive(archive, source);
    } finally {
      archive.free();
    }
    for (let index = 0; index < files.count; index++)
      if (files.name(index) === "BasicData/CDataBase.dat") database = files.parse(index);
  } finally {
    files.free();
  }
  if (!database) throw new Error("The archive has no BasicData/CDataBase.dat");

  save.variables.types.forEach((type, typeIndex) => {
    const named = database.types[typeIndex];
    if (!named) return;
    type.rows.forEach((row, rowIndex) => {
      let number = 0;
      let string = 0;
      // A kind of 2000 or more is a string; a row keeps its numbers and strings apart.
      type.kinds.forEach((kind, field) => {
        const value = kind >= 2000 ? text(row.strings[string++] ?? "") : (row.numbers[number++] ?? 0);
        if (value === 0 || value === "") return;
        const rowName = text(named.rows[rowIndex]?.name ?? "");
        const fieldName = text(named.fields[field]?.name ?? "");
        console.log(`  [${typeIndex}] ${text(named.name)} / row ${rowIndex} ${rowName} / ${field} ${fieldName} = ${value}`);
      });
    });
  });
}

if (payloadOut) await writeFile(payloadOut, payload, { flag: "wx" });
