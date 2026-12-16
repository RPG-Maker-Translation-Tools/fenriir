/* Read one save, check it writes back, and print the game's variable database by name. The game folder defaults
 * to the one above the save's `Save` folder. Text that is not UTF-8 is printed as the bytes the game stores.
 *
 * save <file.sav> [--game <game dir>] [--payload <out>] */

#include "files.h"

#include "yyjson/yyjson.h"
#include <fenriir/fenriir.h>

#include <string.h>

/* A string, or the list of bytes that stands for text which is not UTF-8. Ends at the first NUL. */
static void print_text(yyjson_val* text) {
    if (yyjson_is_str(text)) {
        fputs(yyjson_get_str(text), stdout);
        return;
    }
    size_t index, count;
    yyjson_val* byte;
    yyjson_arr_foreach(text, index, count, byte) {
        if (!yyjson_get_int(byte))
            break;
        putchar(yyjson_get_int(byte));
    }
}

static bool is_empty_text(yyjson_val* text) {
    if (yyjson_is_str(text))
        return !*yyjson_get_str(text);
    return !yyjson_get_int(yyjson_arr_get_first(text));
}

/* The index of the data file called `name` (ASCII case-insensitive), or the file count. */
static size_t find_file(const FenriirDataFiles* files, const char* name) {
    size_t index = 0, len = 0, want_len = strlen(name);
    for (; index < fenriir_datafiles_count(files); index++) {
        const uint8_t* found = fenriir_datafiles_name(files, index, &len);
        if (len != want_len)
            continue;
        bool match = true;
        for (size_t i = 0; i < len && match; i++) {
            uint8_t a = found[i];
            uint8_t b = (uint8_t)name[i];
            if (a >= 'A' && a <= 'Z')
                a += 'a' - 'A';
            if (b >= 'A' && b <= 'Z')
                b += 'a' - 'A';
            match = (a == b);
        }
        if (match)
            break;
    }
    return index;
}

/* The game's CDataBase as JSON, which holds the names of everything a save numbers. */
static yyjson_doc* read_database(const char* dir) {
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirGame* game = fenriir_game_open(dir, &error);
    FenriirDataFiles* files = game ? fenriir_datafiles_load(game, NULL, NULL, 0, &error) : NULL;
    yyjson_doc* doc = NULL;
    if (files) {
        FenriirDecoded* dat = fenriir_datafiles_decode(files, find_file(files, "BasicData/CDataBase.dat"), &error);
        FenriirDecoded* project =
            fenriir_datafiles_decode(files, find_file(files, "BasicData/CDataBase.project"), &error);
        if (dat && project) {
            FenriirBuffer json = fenriir_database_decoded_to_json(dat, project, &error);
            if (json.data)
                doc = yyjson_read((const char*)json.data, json.len, 0);
            fenriir_buffer_free(json);
        }
        fenriir_decoded_free(dat);
        fenriir_decoded_free(project);
    }
    fenriir_datafiles_free(files);
    fenriir_game_free(game);
    return doc;
}

static void print_variables(yyjson_val* types, yyjson_val* named_types) {
    size_t index, count;
    yyjson_val* type;
    yyjson_arr_foreach(types, index, count, type) {
        yyjson_val* named = yyjson_arr_get(named_types, index);
        if (!named)
            continue;
        yyjson_val* kinds = yyjson_obj_get(type, "kinds");
        bool printed_type = false;
        size_t row_index, row_count;
        yyjson_val* row;
        yyjson_arr_foreach(yyjson_obj_get(type, "rows"), row_index, row_count, row) {
            bool printed_row = false;
            size_t next_number = 0, next_text = 0, field, field_count;
            yyjson_val* kind;
            yyjson_arr_foreach(kinds, field, field_count, kind) {
                /* A kind of 2000 or more is a string; a row keeps its numbers and strings apart. */
                bool is_text = yyjson_get_uint(kind) >= 2000;
                yyjson_val* value = is_text ? yyjson_arr_get(yyjson_obj_get(row, "strings"), next_text++)
                                            : yyjson_arr_get(yyjson_obj_get(row, "numbers"), next_number++);
                if (!value || (is_text ? is_empty_text(value) : yyjson_get_int(value) == 0))
                    continue;
                if (!printed_type) {
                    printf("  [%zu] ", index);
                    print_text(yyjson_obj_get(named, "name"));
                    putchar('\n');
                    printed_type = true;
                }
                if (!printed_row) {
                    printf("    row %zu ", row_index);
                    print_text(yyjson_obj_get(yyjson_arr_get(yyjson_obj_get(named, "rows"), row_index), "name"));
                    putchar('\n');
                    printed_row = true;
                }
                printf("      %2zu ", field);
                print_text(yyjson_obj_get(yyjson_arr_get(yyjson_obj_get(named, "fields"), field), "name"));
                printf(" = ");
                if (is_text)
                    print_text(value);
                else
                    printf("%d", yyjson_get_int(value));
                putchar('\n');
            }
        }
    }
}

int main(int argc, char** argv) {
    const char *game_dir = NULL, *payload_out = NULL;
    bool usage = argc < 2;
    for (int index = 2; index < argc && !usage; index += 2) {
        if (index + 1 < argc && strcmp(argv[index], "--game") == 0)
            game_dir = argv[index + 1];
        else if (index + 1 < argc && strcmp(argv[index], "--payload") == 0)
            payload_out = argv[index + 1];
        else
            usage = true;
    }
    if (usage) {
        fprintf(stderr, "Usage: save <file.sav> [--game <game dir>] [--payload <out>]\n");
        return 2;
    }

    size_t len = 0;
    uint8_t* bytes = read_file(argv[1], &len);
    if (!bytes) {
        fprintf(stderr, "Cannot read %s\n", argv[1]);
        return 1;
    }
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirBuffer payload = fenriir_save_payload(bytes, len, &error);
    if (!payload.data) {
        fprintf(stderr, "%s: %s\n", argv[1], fenriir_error_name(error));
        free(bytes);
        return 1;
    }
    printf("%s\n  payload %zu bytes\n", argv[1], payload.len);

    FenriirBuffer json = fenriir_save_to_json(bytes, len, &error);
    yyjson_doc* save = json.data ? yyjson_read((const char*)json.data, json.len, 0) : NULL;
    int status = 0;
    if (save) {
        yyjson_val* root = yyjson_doc_get_root(save);
        yyjson_val* types = yyjson_obj_get(yyjson_obj_get(root, "variables"), "types");
        printf(
            "  %s generation, file version %#x, title ",
            yyjson_get_str(yyjson_obj_get(root, "generation")),
            yyjson_get_int(yyjson_obj_get(root, "version"))
        );
        print_text(yyjson_obj_get(root, "name"));

        FenriirBuffer written = fenriir_save_from_json(json.data, json.len, &error);
        bool same = written.len == len && written.data && memcmp(written.data, bytes, len) == 0;
        printf("\n  round trip: bytes %s\n  %zu variable types\n", same ? "yes" : "NO", yyjson_arr_size(types));
        fenriir_buffer_free(written);

        // Text32 includes the trailing NUL in its byte count.
        yyjson_mut_doc* edit = yyjson_doc_mut_copy(save, NULL);
        yyjson_mut_val* part = edit ? yyjson_mut_obj_get(yyjson_mut_doc_get_root(edit), "part1") : NULL;
        size_t size = 0;
        char* text = NULL;
        if (part &&
            yyjson_mut_obj_put(part, yyjson_mut_str(edit, "name"), yyjson_mut_strn(edit, "Opening", sizeof "Opening")))
            text = yyjson_mut_write(edit, 0, &size);
        if (text) {
            FenriirBuffer edited = fenriir_save_from_json((const uint8_t*)text, size, &error);
            if (!edited.data)
                status = 1;
            fenriir_buffer_free(edited);
            free(text);
        } else {
            status = 1;
        }
        yyjson_mut_doc_free(edit);

        /* `<game>/Save/<file>.sav`: drop two components, whichever separator they use. */
        char beside[4096];
        if (!game_dir) {
            snprintf(beside, sizeof beside, "%s", argv[1]);
            for (int parts = 0; parts < 2; parts++) {
                char* slash = strrchr(beside, '/');
                char* backslash = strrchr(beside, '\\');
                if (backslash && (!slash || backslash > slash))
                    slash = backslash;
                if (slash) {
                    if (slash == beside || (slash == beside + 2 && beside[1] == ':'))
                        slash[1] = '\0';
                    else
                        *slash = '\0';
                } else {
                    strcpy(beside, ".");
                }
            }
            game_dir = beside;
        }
        yyjson_doc* database = read_database(game_dir);
        if (database)
            print_variables(types, yyjson_obj_get(yyjson_doc_get_root(database), "types"));
        else
            printf("  (no CDataBase found at %s - values are not named)\n", game_dir);
        yyjson_doc_free(database);
    } else {
        printf("  not read into records: %s\n", fenriir_error_name(error));
    }

    if (payload_out && !save_new(payload_out, payload.data, payload.len)) {
        fprintf(stderr, "Cannot write %s\n", payload_out);
        status = 1;
    }
    yyjson_doc_free(save);
    fenriir_buffer_free(json);
    fenriir_buffer_free(payload);
    free(bytes);
    return status;
}
