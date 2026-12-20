// Extract one data archive, trying the built-in keys.
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, relative, resolve } from "node:path";
import api from "../pkg-node/fenriir_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node unpack.mjs <Data.wolf> <output dir>");

const WINDOWS_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i;
const WINDOWS_UNSAFE = /[<>:"|?*\x00-\x1f]/;

function isSafePath(decoded) {
  const parts = decoded.split("/").filter(Boolean);
  return (
    parts.length > 0 &&
    parts.every(
      (part) =>
        part !== "." &&
        part !== ".." &&
        !part.endsWith(".") &&
        !part.endsWith(" ") &&
        !WINDOWS_UNSAFE.test(part) &&
        !WINDOWS_RESERVED.test(part),
    )
  );
}

const root = resolve(output);
const archive = new api.Archive(await readFile(source));
try {
  for (const [index, entry] of archive.entries().entries()) {
    const rel = api.entryName(entry.path, archive.charCodeFormat);
    const target = resolve(root, rel);
    const inside = relative(root, target);
    if (!isSafePath(rel) || !inside || inside.startsWith("..") || isAbsolute(inside)) {
      console.log("Skipping unsafe path", entry.pathLossy);
      continue;
    }
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, archive.read(index), { flag: "wx" });
  }
  console.log(`Extracted from ${archive.entryCount} entries`);
} finally {
  archive.free();
}
