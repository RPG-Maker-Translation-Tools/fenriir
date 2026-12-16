import assert from "node:assert/strict";
import api from "../pkg-node/fenriir_wasm.js";

const rng = new api.Rng(api.RngKind.Msvc, 1);
const seeds = Uint8Array.from({ length: 3 }, () => rng.nextU8());
rng.free();
const data = new TextEncoder().encode("Wolf 2.x payload");
const packed = api.huffmanEncode(api.lzssEncode(data, false));
const restored = api.lzssDecode(api.huffmanDecode(packed));
assert.deepEqual(restored, data);
assert.equal(api.sha512Digest(restored), api.sha512Digest(data));
assert.ok(api.lz4Compress(data).length <= api.lz4CompressBound(data.length));

const encrypted = api.wolf2Encrypt(data, seeds);
assert.notDeepEqual(encrypted, data);
assert.deepEqual(api.wolf2Decrypt(encrypted, seeds), data);
