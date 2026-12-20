/* Replace one file of an archive and repack it.
 *
 * repack <Data.wolf> <entry path> <file> <edited.wolf> */

#include "files.h"

#include <fenriir/fenriir.h>

#include <string.h>

int main(int argc, char** argv) {
    if (argc != 5) {
        fprintf(stderr, "Usage: repack <Data.wolf> <entry path> <file> <edited.wolf>\n");
        return 2;
    }
    size_t size = 0, data_size = 0;
    uint8_t* bytes = read_file(argv[1], &size);
    uint8_t* data = read_file(argv[3], &data_size);
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirArchive* archive = bytes && data ? fenriir_archive_open(bytes, size, NULL, NULL, 0, &error) : NULL;
    FenriirBuilder* builder = archive ? fenriir_archive_rebuild(archive, &error) : NULL;

    bool ok = false;
    FenriirBuffer out = { 0 };
    if (builder) {
        /* Refuse to produce an unchanged archive if the game uses a different path. */
        if (fenriir_builder_replace(builder, (const uint8_t*)argv[2], strlen(argv[2]), data, data_size, &error)) {
            /* finish consumes the builder. */
            out = fenriir_builder_finish(builder, &error);
            ok = out.data && save_new(argv[4], out.data, out.len);
        } else {
            fprintf(stderr, "%s is missing from the archive\n", argv[2]);
            fenriir_builder_free(builder);
        }
    }
    if (!ok)
        fprintf(stderr, "Cannot repack: %s\n", fenriir_error_name(error));

    fenriir_buffer_free(out);
    fenriir_archive_free(archive);
    free(data);
    free(bytes);
    return ok ? 0 : 1;
}
