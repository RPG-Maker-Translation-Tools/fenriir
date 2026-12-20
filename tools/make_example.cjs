// Builds the synthetic example archive and Pro carrier files the example job runs against.
// usage: node tools/make_example.cjs <example.wolf>; the carrier files go to $RUNNER_TEMP.
const fs = require('node:fs');
const api = require('../wasm/pkg-node/fenriir_wasm.js');
const { Builder, Generation, keyFor } = api;
const builder = new Builder(Generation.V8);
builder.setKey(keyFor(0x14b).key);
builder.setCryptVersion(0x14b);
// Wolf encryption needs a body large enough after compression.
let state = 0x12345678;
const payload = Uint8Array.from({ length: 2048 }, () => {
  state ^= state << 13;
  state ^= state >>> 17;
  state ^= state << 5;
  return state & 0xff;
});
builder.insert(Buffer.from('example.bin'), payload);
builder.insert(Buffer.from('MapData/Map001.mps'), fs.readFileSync('fuzz/seeds/map.mps'));
// These commands supply the dictionary for the bundled WolfX asset.
const decoded = new api.Decoded(fs.readFileSync('fuzz/seeds/CommonEvent.dat'), api.FileType.CommonEvent);
const common = decoded.parse();
for (const [code, args, string_args] of [[122, [5], ['magic_word']], [121, [7, 4242], []], [1000, [7], ['Picture', 'my_wolfx_key']]]) {
  common.events[0].commands.push({kind: {code}, args, string_args, indent: 0, move_route: null, terminator: 0, v35_unknown: ''});
}
builder.insert(Buffer.from('BasicData/CommonEvent.dat'), decoded.encode(api.dump(common, api.FileType.CommonEvent)));
fs.writeFileSync(process.argv[2], builder.finish());

const carrier = Buffer.alloc(256 * 96);
for (let i = 0; i < carrier.length; i++) carrier[i] = i;
carrier[0] = 0xa0;
carrier[19] = 17;
const pro = new Builder(Generation.V8);
pro.setKey(api.proDxarcKey(carrier).key);
pro.insert(Buffer.from('note'), Buffer.from('test'));
fs.writeFileSync(process.env.RUNNER_TEMP + '/Game.wolf', carrier);
fs.writeFileSync(process.env.RUNNER_TEMP + '/BasicData.wolf', pro.finish());
