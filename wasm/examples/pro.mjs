// Derive a Wolf Pro archive key from the carrier file and list the archive.
import { readFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [carrier, data] = process.argv.slice(2);
if (!data) throw new Error("Usage: node pro.mjs <Game.wolf> <BasicData.wolf>");

const { version, key, proKey } = api.proDxarcKey(await readFile(carrier));
console.log("Wolf Pro", version);
// Pro v2 appends four more bytes after the key's NUL.
const buffer = proKey ? Uint8Array.of(...key, 0, ...proKey) : key;
const archive = api.Archive.withKey(await readFile(data), buffer);
for (const entry of archive.entries()) console.log(entry.pathLossy);
archive.free();
