/* Open a game, parse its data files and summarise them.
 *
 * inspect <game dir> */

#include "yyjson/yyjson.h"
#include <fenriir/fenriir.h>

#include <stdio.h>

static size_t count_commands(yyjson_val* events, bool paged) {
    size_t total = 0, index, count;
    yyjson_val* event;
    yyjson_arr_foreach(events, index, count, event) {
        if (!paged) {
            total += yyjson_arr_size(yyjson_obj_get(event, "commands"));
            continue;
        }
        size_t page_index, page_count;
        yyjson_val* page;
        yyjson_arr_foreach(yyjson_obj_get(event, "pages"), page_index, page_count, page) total +=
            yyjson_arr_size(yyjson_obj_get(page, "commands"));
    }
    return total;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: inspect <game dir>\n");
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
    printf(
        "root %s, data folder %s, %zu archive(s), Pro: %s\n",
        fenriir_game_root(game),
        fenriir_game_data_folder(game),
        fenriir_game_archive_count(game),
        fenriir_game_is_pro(game) ? "yes" : "no"
    );

    size_t maps = 0, events = 0, commands = 0;
    for (size_t index = 0; index < fenriir_datafiles_count(files); index++) {
        int32_t type = fenriir_datafiles_file_type(files, index);
        /* A .project is read through its .dat, and tilesets have no model. */
        if (type == FENRIIR_FILE_TYPE_PROJECT || type == FENRIIR_FILE_TYPE_TILESET_DATA)
            continue;
        FenriirBuffer json = fenriir_datafiles_to_json(files, index, &error);
        yyjson_doc* doc = json.data ? yyjson_read((const char*)json.data, json.len, 0) : NULL;
        yyjson_val* root = yyjson_doc_get_root(doc);
        yyjson_val* list = yyjson_obj_get(root, "events");
        if (type == FENRIIR_FILE_TYPE_MAP) {
            maps++;
            events += yyjson_arr_size(list);
            commands += count_commands(list, true);
        } else if (type == FENRIIR_FILE_TYPE_COMMON_EVENT) {
            commands += count_commands(list, false);
        }
        size_t name_len = 0;
        const uint8_t* name = fenriir_datafiles_name(files, index, &name_len);
        printf("%.*s: %s\n", (int)name_len, (const char*)name, doc ? "parsed" : fenriir_error_name(error));
        yyjson_doc_free(doc);
        fenriir_buffer_free(json);
    }

    FenriirDictionary* dictionary = fenriir_datafiles_wolfx_dictionary(files, &error);
    FenriirDictionaryCounts counts;
    if (dictionary && fenriir_dictionary_counts(dictionary, &counts))
        printf(
            "wolfx dictionary: %zu keys, %zu string variables, %zu int variables\n",
            counts.keys,
            counts.string_variables,
            counts.int_variables
        );
    printf("%zu maps, %zu events, %zu commands\n", maps, events, commands);

    fenriir_dictionary_free(dictionary);
    fenriir_datafiles_free(files);
    fenriir_game_free(game);
    return 0;
}
