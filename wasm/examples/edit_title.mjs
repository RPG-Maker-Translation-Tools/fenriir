// Change the title in Game.dat and restore its encryption and compression.
import { readFile, writeFile } from "node:fs/promises";
import api from "../pkg-node/fenriir_wasm.js";

const [source, output] = process.argv.slice(2);
if (!output)
  throw new Error("Usage: node edit_title.mjs <Game.dat> <edited.dat>");

const decoded = new api.Decoded(await readFile(source), api.FileType.GameDat);
const game = decoded.parse();
game.title = "The Lost Village";
// Also adjusts the stored sizes and offsets to the new title.
const payload = api.dump(game, api.FileType.GameDat, {
  wasEncrypted: decoded.wasEncrypted,
});
await writeFile(output, decoded.encode(payload), { flag: "wx" });
decoded.free();
