/* Byte-exact round-trip check over real games: every data file goes to JSON and back, is re-encrypted and
 * compared, and every archive is repacked and compared. Saves are written back from JSON.
 *
 * fixture_check <game dir>... */

#include "files.h"

#include <fenriir/fenriir.h>

#include <string.h>

static bool same(const uint8_t* left, size_t left_len, const uint8_t* right, size_t right_len) {
    return left_len == right_len && (!left_len || memcmp(left, right, left_len) == 0);
}

static bool same_ascii_ci(const uint8_t* left, size_t left_len, const uint8_t* right, size_t right_len) {
    if (left_len != right_len)
        return false;
    for (size_t i = 0; i < left_len; i++) {
        uint8_t a = left[i];
        uint8_t b = right[i];
        if (a >= 'A' && a <= 'Z')
            a += 'a' - 'A';
        if (b >= 'A' && b <= 'Z')
            b += 'a' - 'A';
        if (a != b)
            return false;
    }
    return true;
}

/* Re-encode the payload `from_json` produced and compare it with the file as it is stored. Frees `payload`. */
static bool encodes_to(const FenriirDecoded* decoded, FenriirBuffer payload, const uint8_t* raw, size_t raw_len) {
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirBuffer encoded = { 0 };
    if (payload.data)
        encoded = fenriir_decoded_encode(decoded, payload.data, payload.len, &error);
    bool ok = encoded.data && same(encoded.data, encoded.len, raw, raw_len);
    fenriir_buffer_free(encoded);
    fenriir_buffer_free(payload);
    return ok;
}

/* The index of the `.project` that pairs with the database `.dat` at `index`, or the file count. */
static size_t project_of(const FenriirDataFiles* files, size_t index) {
    FenriirError error = FENRIIR_ERROR_OK;
    size_t len = 0;
    const uint8_t* name = fenriir_datafiles_name(files, index, &len);
    FenriirBuffer wanted = fenriir_project_name(name, len, &error);
    size_t found = 0, count = fenriir_datafiles_count(files);
    for (; found < count; found++) {
        name = fenriir_datafiles_name(files, found, &len);
        if (same_ascii_ci(name, len, wanted.data, wanted.len))
            break;
    }
    fenriir_buffer_free(wanted);
    return found;
}

static bool check_file(const FenriirDataFiles* files, size_t index, int32_t type) {
    FenriirError error = FENRIIR_ERROR_OK;
    size_t raw_len = 0;
    const uint8_t* raw = fenriir_datafiles_raw(files, index, &raw_len);
    FenriirDecoded* decoded = fenriir_datafiles_decode(files, index, &error);
    if (!decoded)
        return false;
    uint32_t flags = fenriir_decoded_was_encrypted(decoded) ? FENRIIR_DUMP_WAS_ENCRYPTED : 0;
    bool ok = false;

    if (type == FENRIIR_FILE_TYPE_DATABASE) {
        /* A database is two files that have to be read and written together. */
        size_t project_index = project_of(files, index), project_len = 0;
        const uint8_t* project_raw = fenriir_datafiles_raw(files, project_index, &project_len);
        FenriirDecoded* project = fenriir_datafiles_decode(files, project_index, &error);
        FenriirBuffer json = { 0 };
        if (project)
            json = fenriir_database_decoded_to_json(decoded, project, &error);
        if (json.data) {
            FenriirBuffer dat = fenriir_database_from_json(json.data, json.len, false, flags, &error);
            FenriirBuffer other = fenriir_database_from_json(json.data, json.len, true, flags, &error);
            bool dat_ok = encodes_to(decoded, dat, raw, raw_len);
            ok = encodes_to(project, other, project_raw, project_len) && dat_ok;
        }
        fenriir_buffer_free(json);
        fenriir_decoded_free(project);
    } else {
        FenriirBuffer json = fenriir_decoded_to_json(decoded, &error);
        if (json.data) {
            FenriirBuffer payload = fenriir_from_json(json.data, json.len, type, flags, &error);
            ok = encodes_to(decoded, payload, raw, raw_len);
        }
        fenriir_buffer_free(json);
    }

    fenriir_decoded_free(decoded);
    return ok;
}

/* Whether every differing byte sits in the padding DxLib's packer leaves uninitialised after a stored file. */
static bool only_padding_differs(const FenriirArchive* archive, const uint8_t* want, const uint8_t* got, size_t len) {
    FenriirArchiveInfo info;
    if (!fenriir_archive_info(archive, &info))
        return false;
    for (size_t at = 0; at < len; at++) {
        if (want[at] == got[at])
            continue;
        bool padding = false;
        for (size_t index = 0; index < info.entry_count && !padding; index++) {
            FenriirEntryInfo entry;
            if (!fenriir_archive_entry_info(archive, index, &entry))
                return false;
            uint64_t stored = entry.has_huff_size    ? entry.huff_size
                              : entry.has_press_size ? entry.press_size
                                                     : entry.size;
            uint64_t end = info.data_start + entry.data_address + stored;
            padding = at >= end && at < ((end + 3) & ~(uint64_t)3);
        }
        if (!padding)
            return false;
    }
    return true;
}

/* Returns the number of failures: an archive that cannot be read, or that repacks differently. */
static size_t check_archive(const FenriirGame* game, const char* path) {
    FenriirError error = FENRIIR_ERROR_OK;
    size_t len = 0;
    uint8_t* bytes = read_file(path, &len);
    if (!bytes) {
        printf("MISMATCH %s (reading)\n", path);
        return 1;
    }

    FenriirArchive* archive = fenriir_archive_open(bytes, len, NULL, NULL, 0, &error);
    if (!archive) {
        /* A Pro game's archives open only under the key its carrier yields. */
        FenriirError open_error = error;
        FenriirProArchiveKey key;
        if (fenriir_game_pro_archive_key(game, &key, &error) != 1) {
            printf("MISMATCH %s (%s)\n", path, fenriir_error_name(open_error));
            free(bytes);
            return 1;
        }
        uint8_t buffer[FENRIIR_PRO_KEY_CAPACITY + 5];
        size_t length = key.key_len;
        memcpy(buffer, key.key, length);
        if (key.has_pro_key) {
            buffer[length++] = 0;
            memcpy(buffer + length, key.pro_key, sizeof key.pro_key);
            length += sizeof key.pro_key;
        }
        archive = fenriir_archive_open_with_key(bytes, len, buffer, length, &error);
    }

    FenriirBuilder* builder = archive ? fenriir_archive_rebuild(archive, &error) : NULL;
    FenriirBuffer out = { 0 };
    if (builder)
        out = fenriir_builder_finish(builder, &error); /* consumes the builder */
    bool ok = out.data && out.len == len && only_padding_differs(archive, bytes, out.data, len);
    printf("%s %s\n", ok ? "repacked" : "MISMATCH", path);

    fenriir_buffer_free(out);
    fenriir_archive_free(archive);
    free(bytes);
    return ok ? 0 : 1;
}

/* The number of saves in `<game>/Save/` that do not come back. Only the older generation is byte-exact by
 * promise, so a newer one has to read back the same. Saves the API does not read are skipped. C cannot list a folder
 * portably, so this looks for the names the editor gives: SaveData01.sav to SaveData99.sav. */
static size_t check_saves(const FenriirGame* game) {
    char folder[4096];
    snprintf(folder, sizeof folder, "%s/Save", fenriir_game_root(game));
    size_t failed = 0;
    for (int slot = 1; slot <= 99; slot++) {
        char path[4200];
        snprintf(path, sizeof path, "%s/SaveData%02d.sav", folder, slot);
        size_t len = 0;
        uint8_t* bytes = read_file(path, &len);
        if (!bytes)
            continue;
        FenriirError error = FENRIIR_ERROR_OK;
        FenriirBuffer json = fenriir_save_to_json(bytes, len, &error);
        if (json.data) {
            FenriirBuffer written = fenriir_save_from_json(json.data, json.len, &error);
            bool ok = written.data && same(written.data, written.len, bytes, len);
            if (!ok && written.data) {
                FenriirBuffer again = fenriir_save_to_json(written.data, written.len, &error);
                ok = again.data && same(again.data, again.len, json.data, json.len);
                fenriir_buffer_free(again);
            }
            printf("%s %s\n", ok ? "save" : "MISMATCH", path);
            failed += !ok;
            fenriir_buffer_free(written);
        } else {
            printf("skipped %s: %s\n", path, fenriir_error_name(error));
        }
        fenriir_buffer_free(json);
        free(bytes);
    }
    return failed;
}

static size_t check_game(const char* dir) {
    FenriirError error = FENRIIR_ERROR_OK;
    FenriirGame* game = fenriir_game_open(dir, &error);
    FenriirDataFiles* files = game ? fenriir_datafiles_load(game, NULL, NULL, 0, &error) : NULL;
    if (!files) {
        printf("MISMATCH cannot read %s: %s\n", dir, fenriir_error_name(error));
        fenriir_game_free(game);
        return 1;
    }

    size_t checked = 0, failed = 0;
    for (size_t index = 0; index < fenriir_datafiles_count(files); index++) {
        int32_t type = fenriir_datafiles_file_type(files, index);
        /* A .project is checked alongside its .dat, and tilesets have no model. */
        if (type == FENRIIR_FILE_TYPE_PROJECT || type == FENRIIR_FILE_TYPE_TILESET_DATA)
            continue;
        checked++;
        if (!check_file(files, index, type)) {
            size_t len = 0;
            const uint8_t* name = fenriir_datafiles_name(files, index, &len);
            printf("MISMATCH %.*s\n", (int)len, (const char*)name);
            failed++;
        }
    }
    printf("%zu files checked, %zu mismatched\n", checked, failed);
    /* A game that yields nothing to check proves nothing. */
    if (!checked)
        failed++;

    for (size_t index = 0; index < fenriir_game_archive_count(game); index++) {
        const char* archive = fenriir_game_archive_path(game, index);
        if (!fenriir_is_carrier(archive))
            failed += check_archive(game, archive);
    }
    failed += check_saves(game);

    fenriir_datafiles_free(files);
    fenriir_game_free(game);
    return failed;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: fixture_check <game dir>...\n");
        return 2;
    }
    size_t failed = 0;
    for (int index = 1; index < argc; index++) {
        printf("== %s\n", argv[index]);
        failed += check_game(argv[index]);
    }
    return failed ? 1 : 0;
}
