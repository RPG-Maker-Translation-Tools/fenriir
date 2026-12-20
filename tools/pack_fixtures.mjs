// Pack a tree of generated files into one archive per DXA generation. The bytes are those of
// fixtures/pack_v{5,6,8}.bin.
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import api from "../wasm/pkg-node/fenriir_wasm.js";

const [output] = process.argv.slice(2);
if (!output) throw new Error("Usage: node tools/pack_fixtures.mjs <output dir>");

const pattern = new TextEncoder().encode("WOLF RPG Editor data block; ");
const repetitive = (length) => Uint8Array.from({ length }, (_, index) => pattern[index % pattern.length]);
const noise = (length, seed) =>
  Uint8Array.from({ length }, () => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return seed >>> 16;
  });
const tree = [
  ["a.txt", repetitive(37)],
  ["MixedCase.Dat", noise(1500, 0x101)],
  ["incompressible.bin", noise(4096, 0xc0de)],
  ["repeat.bin", repetitive(30000)],
  ["empty.bin", new Uint8Array()],
  ["big.bin", repetitive(80000)],
  ["sub/nested.txt", repetitive(500)],
  ["sub/deep/deep.bin", noise(2000, 0x202)],
];

for (const [name, generation, key] of [
  ["pack_v5", api.Generation.V5, "fenriir-v5-test-key"],
  ["pack_v6", api.Generation.V6, "fenriir-v6-test-key"],
  ["pack_v8", api.Generation.V8, "fenriir-v8-test-key"],
]) {
  const builder = new api.Builder(generation);
  builder.setOptions(api.wolfOptions());
  // The key includes its NUL.
  builder.setKey(new TextEncoder().encode(`${key}\0`));
  for (const [path, data] of tree) builder.insert(new TextEncoder().encode(path), data);
  const path = join(output, `${name}.bin`);
  const packed = builder.finish();
  await writeFile(path, packed, { flag: "wx" });
  console.log(`${path}: ${packed.length} bytes`);
}
