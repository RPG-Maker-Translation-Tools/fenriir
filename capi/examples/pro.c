/* Derive a Wolf Pro archive key from the carrier file and list the archive.
 *
 * pro <Game.wolf> <BasicData.wolf> */

#include "files.h"

#include <fenriir/fenriir.h>

#include <string.h>

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: pro <Game.wolf> <BasicData.wolf>\n");
        return 2;
    }
    size_t carrier_size = 0, size = 0;
    uint8_t* carrier = read_file(argv[1], &carrier_size);
    uint8_t* bytes = read_file(argv[2], &size);
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirProArchiveKey key;
    FenriirArchive* archive = NULL;
    if (carrier && bytes && fenriir_pro_dxarc_key(carrier, carrier_size, &key, &error)) {
        /* Pro v2 appends four more bytes after the key's NUL. */
        uint8_t buffer[FENRIIR_PRO_KEY_CAPACITY + 5];
        size_t length = key.key_len;
        memcpy(buffer, key.key, length);
        if (key.has_pro_key) {
            buffer[length++] = 0;
            memcpy(buffer + length, key.pro_key, sizeof key.pro_key);
            length += sizeof key.pro_key;
        }
        archive = fenriir_archive_open_with_key(bytes, size, buffer, length, &error);
    }

    if (archive) {
        for (size_t index = 0; index < fenriir_archive_entry_count(archive); index++) {
            size_t name_len = 0;
            const uint8_t* name = fenriir_archive_entry_name(archive, index, &name_len);
            printf("%.*s\n", (int)name_len, (const char*)name);
        }
    } else {
        fprintf(stderr, "Cannot open the archive: %s\n", fenriir_error_name(error));
    }

    bool ok = archive != NULL;
    fenriir_archive_free(archive);
    free(bytes);
    free(carrier);
    return ok ? 0 : 1;
}
