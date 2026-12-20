/* Print every piece of displayed text in a game's maps and common events. Text that is not UTF-8 is printed as
 * the bytes the game stores, so pipe it through your converter of choice.
 *
 *     dump_text <game dir> */
#include <fenriir/fenriir.h>
#include "yyjson/yyjson.h"

#include <stdio.h>

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: dump_text <game dir>\n");
        return 2;
    }
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirGame* game = fenriir_game_open(argv[1], &error);
    FenriirDataFiles* files = game ? fenriir_datafiles_load(game, NULL, NULL, 0, &error) : NULL;
    if (!files) {
        fprintf(stderr, "Cannot read the game: %s\n", fenriir_error_name(error));
        fenriir_game_free(game);
        return 1;
    }

    size_t total = 0;
    for (size_t file = 0; file < fenriir_datafiles_count(files); file++) {
        int32_t type = fenriir_datafiles_file_type(files, file);
        if (type != FENRIIR_FILE_TYPE_MAP && type != FENRIIR_FILE_TYPE_COMMON_EVENT)
            continue;
        FenriirDecoded* decoded = fenriir_datafiles_decode(files, file, &error);
        if (!decoded)
            continue;
        size_t name_len = 0;
        const uint8_t* name = fenriir_datafiles_name(files, file, &name_len);
        FenriirBuffer json = fenriir_commands_json(decoded, &error);
        yyjson_doc* doc = json.data ? yyjson_read((const char*)json.data, json.len, 0) : NULL;

        size_t index, count;
        yyjson_val* command;
        yyjson_arr_foreach(yyjson_doc_get_root(doc), index, count, command) {
            size_t text_index, text_count;
            yyjson_val* text;
            yyjson_arr_foreach(yyjson_obj_get(command, "displayed_text"), text_index, text_count, text) {
                const char* kind = yyjson_get_str(yyjson_obj_get(command, "kind"));
                printf("%.*s:%d %s: ", (int)name_len, (const char*)name,
                       yyjson_get_int(yyjson_obj_get(command, "event")),
                       kind ? kind : "?");
                if (yyjson_is_str(text)) {
                    fputs(yyjson_get_str(text), stdout);
                } else {
                    size_t byte_index, byte_count;
                    yyjson_val* byte;
                    yyjson_arr_foreach(text, byte_index, byte_count, byte)
                        putchar(yyjson_get_int(byte));
                }
                putchar('\n');
                total++;
            }
        }
        yyjson_doc_free(doc);
        fenriir_buffer_free(json);
        fenriir_decoded_free(decoded);
    }
    fprintf(stderr, "%zu strings\n", total);

    fenriir_datafiles_free(files);
    fenriir_game_free(game);
    return 0;
}
