/* Rename the first event of the first map that has one, and repack the archive.
 *
 *     basic <Data.wolf> <edited.wolf> */
#include <fenriir/fenriir.h>
#include "files.h"
#include "yyjson/yyjson.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Returns the re-encoded map, or an empty buffer if it has no events. */
static FenriirBuffer rename_event(const uint8_t* raw, size_t raw_len) {
    FenriirBuffer encoded = { 0 };
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirDecoded* decoded = fenriir_decoded_load(raw, raw_len, FENRIIR_FILE_TYPE_MAP, -1, &error);
    if (!decoded)
        return encoded;

    FenriirBuffer json = fenriir_decoded_to_json(decoded, &error);
    yyjson_doc* doc = json.data ? yyjson_read((const char*)json.data, json.len, 0) : NULL;
    yyjson_mut_doc* edit = doc ? yyjson_doc_mut_copy(doc, NULL) : NULL;
    yyjson_mut_val* event =
        yyjson_mut_arr_get_first(yyjson_mut_obj_get(yyjson_mut_doc_get_root(edit), "events"));
    /* Replaced rather than set in place: a name that is not UTF-8 is an array of bytes. */
    if (event && yyjson_mut_obj_put(event, yyjson_mut_str(edit, "name"), yyjson_mut_str(edit, "Opening"))) {
        size_t length = 0;
        char* edited = yyjson_mut_write(edit, 0, &length);
        if (edited) {
            uint32_t flags = fenriir_decoded_was_encrypted(decoded) ? FENRIIR_DUMP_WAS_ENCRYPTED : 0;
            FenriirBuffer payload =
                fenriir_from_json((const uint8_t*)edited, length, FENRIIR_FILE_TYPE_MAP, flags, &error);
            /* Put the original encryption and compression back. */
            if (payload.data)
                encoded = fenriir_decoded_encode(decoded, payload.data, payload.len, &error);
            fenriir_buffer_free(payload);
            free(edited);
        }
    }

    yyjson_mut_doc_free(edit);
    yyjson_doc_free(doc);
    fenriir_buffer_free(json);
    fenriir_decoded_free(decoded);
    return encoded;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: basic Data.wolf edited.wolf\n");
        return 2;
    }

    size_t size = 0;
    uint8_t* bytes = read_file(argv[1], &size);
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirArchive* archive = bytes ? fenriir_archive_open(bytes, size, NULL, NULL, 0, &error) : NULL;
    FenriirBuilder* builder = archive ? fenriir_archive_rebuild(archive, &error) : NULL;
    if (!builder) {
        fprintf(stderr, "Cannot open the archive\n");
        fenriir_archive_free(archive);
        free(bytes);
        return 1;
    }

    bool renamed = false;
    size_t count = fenriir_archive_entry_count(archive);
    for (size_t idx = 0; idx < count && !renamed; idx++) {
        size_t name_len = 0;
        const uint8_t* name = fenriir_archive_entry_name(archive, idx, &name_len);
        if (fenriir_classify(name, name_len) != FENRIIR_FILE_TYPE_MAP)
            continue;

        FenriirBuffer raw = fenriir_archive_read(archive, idx, &error);
        if (!raw.data)
            continue;
        FenriirBuffer encoded = rename_event(raw.data, raw.len);
        renamed = encoded.data && fenriir_builder_replace(builder, name, name_len, encoded.data, encoded.len, &error);
        fenriir_buffer_free(encoded);
        fenriir_buffer_free(raw);
    }

    /* finish consumes the builder, so it is not freed afterwards. */
    FenriirBuffer out = fenriir_builder_finish(builder, &error);
    bool ok = renamed && out.data && save_new(argv[2], out.data, out.len);
    if (!ok)
        fprintf(stderr, "No map events found, or cannot create the output\n");

    fenriir_buffer_free(out);
    fenriir_archive_free(archive);
    free(bytes);
    return ok ? 0 : 1;
}
