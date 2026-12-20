/* Change the title in Game.dat and restore its encryption and compression.
 *
 * edit_title <Game.dat> <edited.dat> */

#include "files.h"

#include "yyjson/yyjson.h"
#include <fenriir/fenriir.h>

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "Usage: edit_title <Game.dat> <edited.dat>\n");
        return 2;
    }
    size_t size = 0;
    uint8_t* input = read_file(argv[1], &size);
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirDecoded* decoded = input ? fenriir_decoded_load(input, size, FENRIIR_FILE_TYPE_GAME_DAT, -1, &error) : NULL;
    FenriirBuffer json = { 0 };
    if (decoded)
        json = fenriir_decoded_to_json(decoded, &error);
    yyjson_doc* doc = json.data ? yyjson_read((const char*)json.data, json.len, 0) : NULL;
    yyjson_mut_doc* edit = doc ? yyjson_doc_mut_copy(doc, NULL) : NULL;

    bool ok = false;
    size_t length = 0;
    char* text = NULL;
    /* Replaced rather than set in place: a title that is not UTF-8 is an array of bytes. */
    if (edit && yyjson_mut_obj_put(
                    yyjson_mut_doc_get_root(edit),
                    yyjson_mut_str(edit, "title"),
                    yyjson_mut_str(edit, "The Lost Village")
                ))
        text = yyjson_mut_write(edit, 0, &length);
    if (text) {
        uint32_t flags = fenriir_decoded_was_encrypted(decoded) ? FENRIIR_DUMP_WAS_ENCRYPTED : 0;
        /* Also adjusts the stored sizes and offsets to the new title. */
        FenriirBuffer payload =
            fenriir_from_json((const uint8_t*)text, length, FENRIIR_FILE_TYPE_GAME_DAT, flags, &error);
        if (payload.data) {
            FenriirBuffer encoded = fenriir_decoded_encode(decoded, payload.data, payload.len, &error);
            ok = encoded.data && save_new(argv[2], encoded.data, encoded.len);
            fenriir_buffer_free(encoded);
        }
        fenriir_buffer_free(payload);
    }
    if (!ok)
        fprintf(stderr, "Cannot edit the title: %s\n", fenriir_error_name(error));

    free(text);
    yyjson_mut_doc_free(edit);
    yyjson_doc_free(doc);
    fenriir_buffer_free(json);
    fenriir_decoded_free(decoded);
    free(input);
    return ok ? 0 : 1;
}
