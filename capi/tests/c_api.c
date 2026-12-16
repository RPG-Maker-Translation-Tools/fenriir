#include <fenriir/fenriir.h>

#include <assert.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* malloc covers the alignments used by this test. */
static uint8_t* test_alloc(size_t size, size_t align) {
    return align <= _Alignof(max_align_t) ? malloc(size ? size : 1) : NULL;
}

static void test_free(uint8_t* ptr, size_t size, size_t align) {
    (void)size;
    (void)align;
    free(ptr);
}

int main(void) {
    if (fenriir_set_allocator(NULL, NULL) ||
        fenriir_set_allocator(test_alloc, NULL) ||
        fenriir_set_allocator(NULL, test_free) ||
        !fenriir_set_allocator(test_alloc, test_free) ||
        fenriir_set_allocator(test_alloc, test_free)) {
        return 1;
    }
    const uint8_t plain[] = "hello hello hello";
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirBuffer packed = fenriir_lzss_encode(plain, sizeof plain, false, &error);
    assert(error == FENRIIR_ERROR_OK && packed.data != NULL);

    FenriirBuffer decoded = fenriir_lzss_decode(packed.data, packed.len, &error);
    assert(error == FENRIIR_ERROR_OK && decoded.data != NULL && decoded.len == sizeof plain);
    assert(memcmp(decoded.data, plain, sizeof plain) == 0);  // NOLINT(clang-analyzer-unix.cstring.NullArg)

    fenriir_buffer_free(decoded);
    fenriir_buffer_free(packed);
    return 0;
}
