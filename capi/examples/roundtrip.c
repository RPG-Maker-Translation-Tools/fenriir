/* The whole round trip, through the C API: open an archive, decode every data file in it, turn it
 * into JSON and back, put the encryption and compression back on, and repack the archive - then
 * check that with nothing edited you get the very same bytes back.
 *
 * One deviation is known and expected: an archive made by an old (pre-3.x) packer repacks
 * identically except for a byte in its alignment padding, which that packer left uninitialised.
 *
 *     roundtrip <in.wolf> <out.wolf> [archive key] [event name]
 *
 * The key is only needed for an archive that is not keyed with one of Wolf's own.
 *
 * Supply a name to rename the first event on each map. */
#include <fenriir/fenriir.h>
#include "yyjson/yyjson.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t* read_file(const char* path, size_t* out_len) {
    FILE* file = fopen(path, "rb");
    if (!file) {
        return NULL;
    }
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    if (size < 0) { /* a pipe, say, which has no size */
        fclose(file);
        return NULL;
    }
    fseek(file, 0, SEEK_SET);
    uint8_t* buf = malloc(size > 0 ? (size_t)size : 1);
    if (!buf || fread(buf, 1, (size_t)size, file) != (size_t)size) {
        free(buf);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *out_len = (size_t)size;
    return buf;
}

static int write_file(const char* path, const uint8_t* data, size_t len) {
    FILE* file = fopen(path, "wbx");
    if (!file) {
        return 0;
    }
    int success = fwrite(data, 1, len, file) == len;
    return fclose(file) == 0 && success;
}

/* Say why a call failed, with the library's own text when it has some. */
static void report(const char* what, FenriirError error) {
    fprintf(stderr, "%s: %s", what, fenriir_error_name(error));
#ifndef FENRIIR_NO_STD
    size_t len = 0;
    const uint8_t* message = fenriir_last_error_message(&len);
    if (len > 0) {
        fprintf(stderr, " (%.*s)", (int)len, (const char*)message);
    }
#endif
    fputc('\n', stderr);
}

/* Decode one data file, go through JSON and back, and re-encode it. Returns 1 when the result is
 * byte-identical to `raw`, 0 when it is not, and -1 on an error. */
static int round_trip(const uint8_t* raw, size_t raw_len, FenriirFileType type, const char* name, FenriirBuffer* out) {
    FenriirError error = FENRIIR_ERROR_OK;
    int result = -1;

    FenriirDecoded* decoded = fenriir_decoded_load(raw, raw_len, type, -1, &error);
    if (!decoded) {
        report("decode", error);
        return -1;
    }

    FenriirBuffer json = fenriir_decoded_to_json(decoded, &error);
    if (!json.data) {
        report("to json", error);
        goto done;
    }

    size_t length = json.len;
    char* edited = NULL;
    if (name && type == FENRIIR_FILE_TYPE_MAP) {
        yyjson_doc* doc = yyjson_read((const char*)json.data, json.len, 0);
        yyjson_val* events = yyjson_obj_get(yyjson_doc_get_root(doc), "events");
        if (!yyjson_is_arr(events)) {
            yyjson_doc_free(doc);
            fenriir_buffer_free(json);
            goto done;
        }
        if (yyjson_arr_size(events)) {
            yyjson_val* event = yyjson_arr_get_first(events);
            if (yyjson_set_str(yyjson_obj_get(event, "name"), name)) {
                edited = yyjson_write(doc, 0, &length);
            }
            if (!edited) {
                yyjson_doc_free(doc);
                fenriir_buffer_free(json);
                goto done;
            }
        }
        yyjson_doc_free(doc);
    }

    uint32_t flags = fenriir_decoded_was_encrypted(decoded) ? FENRIIR_DUMP_WAS_ENCRYPTED : 0;
    const uint8_t* payload = edited ? (const uint8_t*)edited : json.data;
    FenriirBuffer decoded_again = fenriir_from_json(payload, length, type, flags, &error);
    free(edited);
    fenriir_buffer_free(json);
    if (!decoded_again.data) {
        report("from json", error);
        goto done;
    }

    *out = fenriir_decoded_encode(decoded, decoded_again.data, decoded_again.len, &error);
    fenriir_buffer_free(decoded_again);
    if (!out->data) {
        report("encode", error);
        goto done;
    }

    // NOLINTNEXTLINE(clang-analyzer-unix.cstring.NullArg)
    result = out->len == raw_len && memcmp(out->data, raw, raw_len) == 0;

done:
    fenriir_decoded_free(decoded);
    return result;
}

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <in.wolf> <out.wolf> [archive key] [event name]\n", argv[0]);
        return 2;
    }

    size_t len = 0;
    uint8_t* bytes = read_file(argv[1], &len);
    if (!bytes) {
        fprintf(stderr, "cannot read %s\n", argv[1]);
        return 1;
    }

    FenriirError error = FENRIIR_ERROR_OK;
    const uint8_t* extra_keys[1] = { (const uint8_t*)(argc > 3 ? argv[3] : "") };
    size_t extra_key_lens[1] = { argc > 3 ? strlen(argv[3]) : 0 };
    FenriirArchive* archive = fenriir_archive_open(bytes, len, extra_keys, extra_key_lens, extra_key_lens[0] ? 1 : 0, &error);
    if (!archive) {
        report("open", error);
        free(bytes);
        return 1;
    }

    FenriirArchiveInfo info;
    fenriir_archive_info(archive, &info);
    printf(
        "%zu entries, generation %d, crypt version 0x%X\n",
        info.entry_count,
        (int)info.generation,
        (unsigned)info.crypt_version
    );

    FenriirBuilder* builder = fenriir_archive_rebuild(archive, &error);
    if (!builder) {
        report("rebuild", error);
        fenriir_archive_free(archive);
        free(bytes);
        return 1;
    }

    int files = 0, identical = 0, failed = 0;
    for (size_t idx = 0; idx < info.entry_count; idx++) {
        size_t name_len = 0;
        const uint8_t* name = fenriir_archive_entry_name(archive, idx, &name_len);
        int type = fenriir_classify(name, name_len);
        if (type != FENRIIR_FILE_TYPE_MAP && type != FENRIIR_FILE_TYPE_COMMON_EVENT &&
            type != FENRIIR_FILE_TYPE_GAME_DAT) {
            continue; /* databases need both halves - see fenriir_database_decoded_to_json */
        }

        FenriirBuffer raw = fenriir_archive_read(archive, idx, &error);
        if (!raw.data && raw.len == 0 && error != FENRIIR_ERROR_OK) {
            report("read", error);
            failed++;
            continue;
        }

        FenriirBuffer encoded = { 0 };
        int same = round_trip(raw.data, raw.len, (FenriirFileType)type, argc > 4 ? argv[4] : NULL, &encoded);
        files++;
        if (same < 0) {
            failed++;
        } else {
            identical += same;
            if (!same) {
                printf(
                    "%.*s re-encoded to different bytes (%zu -> %zu)\n",
                    (int)name_len,
                    (const char*)name,
                    raw.len,
                    encoded.len
                );
            }
            if (!fenriir_builder_replace(builder, name, name_len, encoded.data, encoded.len, &error)) {
                report("replace", error);
                failed++;
            }
        }
        fenriir_buffer_free(encoded);
        fenriir_buffer_free(raw);
    }
    printf("%d data files round-tripped, %d byte-identical, %d failed\n", files, identical, failed);

    /* finish consumes the builder, so it is not freed afterwards. */
    FenriirBuffer out = fenriir_builder_finish(builder, &error);
    if (!out.data) {
        report("finish", error);
        fenriir_archive_free(archive);
        free(bytes);
        return 1;
    }

    printf(
        "repacked archive is %s the input (%zu vs %zu bytes)\n",
        out.len == len && memcmp(out.data, bytes, len) == 0 ? "byte-identical to" : "different from",
        out.len,
        len
    );
    if (failed || !write_file(argv[2], out.data, out.len)) {
        fprintf(stderr, "cannot write %s\n", argv[2]);
        fenriir_buffer_free(out);
        fenriir_archive_free(archive);
        free(bytes);
        return 1;
    }

    fenriir_buffer_free(out);
    fenriir_archive_free(archive);
    free(bytes);
    return failed == 0 ? 0 : 1;
}
