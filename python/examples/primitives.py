from fenriir.crypt import sha512
from fenriir.crypt.datadecrypt import v2_0
from fenriir.dxa import huffman, lzss
from fenriir.rng import MsvcRand
from fenriir.rpg import lz4

rng = MsvcRand(1)
seeds = bytes(rng.next_u8() for _ in range(3))
data = b"Wolf 2.x payload"
packed = huffman.encode(lzss.encode(data, False))
restored = lzss.decode(huffman.decode(packed))
assert restored == data
assert sha512.hash(restored) == sha512.hash(data)
assert len(lz4.compress(data)) <= lz4.compress_bound(len(data))

encrypted = v2_0.encrypt(data, seeds)
assert encrypted != data
assert v2_0.decrypt(encrypted, seeds) == data
