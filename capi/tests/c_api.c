#include <fenriir/fenriir.h>

#include <assert.h>
#include <stddef.h>
#include <stdlib.h>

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
    /* A Game.dat magic crosses the boundary in a library-owned buffer. */
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirBuffer magic = fenriir_magic(FENRIIR_FILE_TYPE_GAME_DAT, false, &error);
    assert(error == FENRIIR_ERROR_OK && magic.data != NULL && magic.len != 0);

    fenriir_buffer_free(magic);
    return 0;
}
