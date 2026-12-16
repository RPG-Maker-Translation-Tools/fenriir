// Print every piece of displayed text in an archive's maps and common events.
import { readFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source] = process.argv.slice(2);
if (!source) throw new Error("Usage: node dump_text.mjs <Data.wolf>");

const files = new api.DataFiles();
try {
  const archive = new api.Archive(await readFile(source));
  try {
    files.addArchive(archive);
  } finally {
    archive.free();
  }
  const shiftJis = new TextDecoder("shift_jis");

  let total = 0;
  for (let index = 0; index < files.count; index++) {
    const type = files.fileType(index);
    if (type !== api.FileType.Map && type !== api.FileType.CommonEvent)
      continue;
    const decoded = files.decode(index);
    try {
      for (const command of decoded.commands()) {
        for (const text of command.displayedText) {
          // Text that is not UTF-8 arrives as bytes.
          const line =
            typeof text === "string"
              ? text
              : shiftJis.decode(Uint8Array.from(text));
          console.log(
            `${files.name(index)}:${command.event} ${command.kind}: ${line.replaceAll("\n", "\\n")}`,
          );
          total++;
        }
      }
    } finally {
      decoded.free();
    }
  }
  console.error(`${total} strings`);
} finally {
  files.free();
}
