/* Pack a tree of generated files into one archive per DXA generation. The bytes are those of
 * fixtures/pack_v{5,6,8}.bin.
 *
 *     pack_fixtures <output dir> */
#include <fenriir/fenriir.h>
#include "files.h"

#include <string.h>

static uint8_t buffer[80000];

static size_t repetitive(size_t length) {
    const char* pattern = "WOLF RPG Editor data block; ";
    for (size_t index = 0; index < length; index++)
        buffer[index] = (uint8_t)pattern[index % strlen(pattern)];
    return length;
}

static size_t noise(size_t length, uint32_t seed) {
    for (size_t index = 0; index < length; index++) {
        seed = seed * 1103515245u + 12345u;
        buffer[index] = (uint8_t)(seed >> 16);
    }
    return length;
}

static bool insert(FenriirBuilder* builder, const char* path, size_t length, FenriirError* error) {
    return fenriir_builder_insert(builder, (const uint8_t*)path, strlen(path), buffer, length, error);
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: pack_fixtures <output dir>\n");
        return 2;
    }
    const struct {
        const char* name;
        FenriirGeneration generation;
        const char* key;
    } targets[] = {
        { "pack_v5", FENRIIR_GENERATION_V5, "fenriir-v5-test-key" },
        { "pack_v6", FENRIIR_GENERATION_V6, "fenriir-v6-test-key" },
        { "pack_v8", FENRIIR_GENERATION_V8, "fenriir-v8-test-key" },
    };

    for (size_t target = 0; target < sizeof targets / sizeof *targets; target++) {
        FenriirError error = FENRIIR_ERROR_OK;
        FenriirBuilder* builder = fenriir_builder_new(targets[target].generation, &error);
        FenriirEncodeOptions options;
        fenriir_builder_options_wolf(&options);
        /* The key includes its NUL. */
        bool ok = builder && fenriir_builder_set_options(builder, &options) &&
                  fenriir_builder_set_key(builder, (const uint8_t*)targets[target].key,
                                          strlen(targets[target].key) + 1, &error) &&
                  insert(builder, "a.txt", repetitive(37), &error) &&
                  insert(builder, "MixedCase.Dat", noise(1500, 0x101), &error) &&
                  insert(builder, "incompressible.bin", noise(4096, 0xC0DE), &error) &&
                  insert(builder, "repeat.bin", repetitive(30000), &error) &&
                  insert(builder, "empty.bin", 0, &error) &&
                  insert(builder, "big.bin", repetitive(80000), &error) &&
                  insert(builder, "sub/nested.txt", repetitive(500), &error) &&
                  insert(builder, "sub/deep/deep.bin", noise(2000, 0x202), &error);
        if (!ok) {
            fprintf(stderr, "Cannot pack: %s\n", fenriir_error_name(error));
            fenriir_builder_free(builder);
            return 1;
        }

        FenriirBuffer packed = fenriir_builder_finish(builder, &error);
        char path[4096];
        snprintf(path, sizeof path, "%s/%s.bin", argv[1], targets[target].name);
        ok = packed.data && save_new(path, packed.data, packed.len);
        if (ok)
            printf("%s: %zu bytes\n", path, packed.len);
        fenriir_buffer_free(packed);
        if (!ok)
            return 1;
    }
    return 0;
}
