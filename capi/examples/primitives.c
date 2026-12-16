#include <fenriir/fenriir.h>

#include <string.h>

int main(void) {
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirRng* rng = fenriir_rng_new(FENRIIR_RNG_KIND_MSVC, 1, &error);
    if (!rng)
        return 1;
    uint8_t seeds[3];
    for (size_t idx = 0; idx < sizeof seeds; ++idx) {
        if (!fenriir_rng_next_u8(rng, &seeds[idx])) {
            fenriir_rng_free(rng);
            return 1;
        }
    }
    fenriir_rng_free(rng);

    const uint8_t data[] = "Wolf 2.x payload";
    const size_t len = sizeof data - 1;
    FenriirBuffer lzss = fenriir_lzss_encode(data, len, false, &error);
    if (!lzss.data)
        return 1;
    FenriirBuffer packed = fenriir_huffman_encode(lzss.data, lzss.len, &error);
    fenriir_buffer_free(lzss);
    if (!packed.data)
        return 1;
    FenriirBuffer block = fenriir_huffman_decode(packed.data, packed.len, &error);
    fenriir_buffer_free(packed);
    if (!block.data)
        return 1;
    FenriirBuffer restored = fenriir_lzss_decode(block.data, block.len, &error);
    fenriir_buffer_free(block);
    uint64_t original[8], copy[8];
    const bool matches = restored.data && restored.len == len && memcmp(restored.data, data, len) == 0 &&
                         fenriir_sha512_hash(data, len, original) && fenriir_sha512_hash(restored.data, len, copy) &&
                         memcmp(original, copy, sizeof copy) == 0;
    fenriir_buffer_free(restored);
    if (!matches)
        return 1;
    FenriirBuffer compressed = fenriir_lz4_compress(data, len, &error);
    const bool fits = compressed.data && compressed.len <= fenriir_lz4_compress_bound(len);
    fenriir_buffer_free(compressed);
    if (!fits)
        return 1;

    FenriirBuffer encrypted = fenriir_wolf2_encrypt(data, len, seeds, &error);
    if (!encrypted.data)
        return 1;
    FenriirBuffer plain = fenriir_wolf2_decrypt(encrypted.data, encrypted.len, seeds, &error);
    const bool ok = encrypted.len == len && memcmp(encrypted.data, data, len) != 0 && plain.data && plain.len == len &&
                    memcmp(plain.data, data, len) == 0;
    fenriir_buffer_free(plain);
    fenriir_buffer_free(encrypted);
    return ok ? 0 : 1;
}
