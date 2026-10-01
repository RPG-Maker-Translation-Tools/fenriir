#include <fenriir/fenriir.h>

#include "yyjson/yyjson.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A genuinely no_std fenriir-capi (--no-default-features) has no allocator of its own and needs
 * one registered with fenriir_set_allocator before any other allocating call - see the README's
 * "no_std" section. Building that variant needs an unstable Cargo flag
 * (-Zbuild-std=core,alloc with panic="abort"), which this example does not attempt; the default,
 * std-enabled build - what examples/README.md builds - already has an allocator, so none of this
 * runs unless FENRIIR_NO_STD is defined for a build that does supply one. */
#ifdef FENRIIR_NO_STD
static uint8_t* host_alloc(size_t size, size_t align) {
    if (size == 0) {
        size = 1;
    }
    /* Plain malloc only guarantees alignof(max_align_t) - 16 bytes on every platform this example
     * targets - so anything within that is a plain malloc; anything stricter goes through the
     * platform's aligned allocator (MSVC's UCRT has no standard aligned_alloc). */
    if (align <= 16) {
        return (uint8_t*)malloc(size);
    }
#if defined(_WIN32)
    return (uint8_t*)_aligned_malloc(size, align);
#else
    size_t rounded = (size + align - 1) & ~(align - 1);
    return (uint8_t*)aligned_alloc(align, rounded);
#endif
}

static void host_free(uint8_t* ptr, size_t size, size_t align) {
    (void)size;
    if (align <= 16) {
        free(ptr);
        return;
    }
#if defined(_WIN32)
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}
#endif /* FENRIIR_NO_STD */

static uint8_t* read_file(const char* path, size_t* out_len) {
    FILE* file = fopen(path, "rb");
    if (!file) {
        return NULL;
    }
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    if (size < 0) {
        fclose(file);
        return NULL;
    }
    uint8_t* buf = malloc((size_t)size ? (size_t)size : 1);
    if (!buf) {
        fclose(file);
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)size, file);
    fclose(file);
    *out_len = got;
    return buf;
}

/* Latin-1 -> UTF-8, one code point per input byte. Caller frees the result with free(). */
static char* latin1_to_utf8(const uint8_t* data, size_t len, size_t* out_len) {
    char* buf = malloc((len * 2) + 1);
    size_t width = 0;
    for (size_t idx = 0; idx < len; idx++) {
        uint8_t byte = data[idx];
        if (byte < 0x80) {
            buf[width++] = (char)byte;
        } else {
            buf[width++] = (char)(0xC0 | (byte >> 6));
            buf[width++] = (char)(0x80 | (byte & 0x3F));
        }
    }
    buf[width] = '\0';
    *out_len = width;
    return buf;
}

/* Adds `key`: <bytes, as Latin-1-mapped UTF-8> to `obj`, copying the encoded text into `doc`. An
 * entry's path is raw bytes in the archive's own code page - usually Shift-JIS - and this crate
 * never transcodes it. Treating each byte as a Latin-1 code point is lossless and yyjson-writes
 * as ordinary valid JSON; a reader who knows the real code page recovers the original byte from
 * the low 8 bits of each code point and decodes from there. */
static void add_bytes(yyjson_mut_doc* doc, yyjson_mut_val* obj, const char* key, const uint8_t* data, size_t len) {
    size_t utf8_len = 0;
    char* utf8 = latin1_to_utf8(data, len, &utf8_len);
    yyjson_mut_obj_add_strncpy(doc, obj, key, utf8, utf8_len);
    free(utf8);
}

/* Read one file out of the archive and hand back what fenriir_to_json made of it, as a value
 * belonging to `doc` - or NULL if the entry is missing, unreadable, or not a kind this API turns
 * into JSON directly (a database needs both its halves, which this example does not chase down). */
static yyjson_mut_val*
entry_to_json(yyjson_mut_doc* doc, FenriirArchive* archive, size_t index, FenriirFileType file_type) {
    FenriirError err = FENRIIR_ERROR_OK;
    FenriirBuffer raw = fenriir_archive_read(archive, index, &err);
    if (err != FENRIIR_ERROR_OK) {
        fenriir_buffer_free(raw);
        return NULL;
    }

    FenriirBuffer json = fenriir_to_json(raw.data, raw.len, file_type, &err);
    fenriir_buffer_free(raw);
    if (err != FENRIIR_ERROR_OK) {
        fenriir_buffer_free(json);
        return NULL;
    }

    /* fenriir_to_json already produced JSON text (via serde_json, in the library itself); reading
     * it back with yyjson and copying the value into our own document is what lets it be spliced
     * into a larger JSON tree rather than shipped out as a second, separate file. */
    yyjson_doc* parsed = yyjson_read((const char*)json.data, json.len, 0);
    fenriir_buffer_free(json);
    if (!parsed) {
        return NULL;
    }

    yyjson_mut_val* copied = yyjson_val_mut_copy(doc, yyjson_doc_get_root(parsed));
    yyjson_doc_free(parsed);
    return copied;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: to_json <Data.wolf> [out.json]\n");
        return 2;
    }

#ifdef FENRIIR_NO_STD
    fenriir_set_allocator(host_alloc, host_free);
#endif

    size_t len = 0;
    uint8_t* data = read_file(argv[1], &len);
    if (!data) {
        fprintf(stderr, "could not read %s\n", argv[1]);
        return 1;
    }

    FenriirError err = FENRIIR_ERROR_OK;
    FenriirArchive* archive = fenriir_archive_open(data, len, NULL, NULL, 0, &err);
    free(data);
    if (!archive) {
        fprintf(stderr, "could not open the archive (error %d)\n", (int)err);
        return 1;
    }

    yyjson_mut_doc* doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val* root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    size_t key_len = 0;
    const uint8_t* key = fenriir_archive_key(archive, &key_len);
    add_bytes(doc, root, "key", key, key_len);

    size_t count = fenriir_archive_entry_count(archive);
    yyjson_mut_obj_add_uint(doc, root, "entryCount", count);

    yyjson_mut_val* entries = yyjson_mut_arr(doc);
    yyjson_mut_obj_add_val(doc, root, "entries", entries);

    /* Game.dat is small and every game has exactly one, which makes it a convenient
     * demonstration of splicing the library's own JSON in - see entry_to_json above. */
    yyjson_mut_val* game_dat_json = NULL;

    for (size_t i = 0; i < count; i++) {
        size_t name_len = 0;
        const uint8_t* name = fenriir_archive_entry_name(archive, i, &name_len);
        if (!name) {
            continue;
        }

        yyjson_mut_val* item = yyjson_mut_arr_add_obj(doc, entries);
        yyjson_mut_obj_add_uint(doc, item, "id", i);
        add_bytes(doc, item, "path", name, name_len);
        yyjson_mut_obj_add_uint(doc, item, "size", fenriir_archive_entry_size(archive, i));

        if (!game_dat_json && name_len >= 8 && memcmp(name + name_len - 8, "Game.dat", 8) == 0) {
            game_dat_json = entry_to_json(doc, archive, i, FENRIIR_FILE_TYPE_GAME_DAT);
        }
    }

    if (game_dat_json) {
        yyjson_mut_obj_add_val(doc, root, "gameDat", game_dat_json);
    }

    fenriir_archive_free(archive);

    const char* out_path = argc >= 3 ? argv[2] : NULL;
    if (out_path) {
        if (!yyjson_mut_write_file(out_path, doc, YYJSON_WRITE_PRETTY, NULL, NULL)) {
            fprintf(stderr, "could not write %s\n", out_path);
            yyjson_mut_doc_free(doc);
            return 1;
        }
        fprintf(stderr, "wrote %s\n", out_path);
    } else {
        size_t written = 0;
        char* text = yyjson_mut_write(doc, YYJSON_WRITE_PRETTY, &written);
        if (text) {
            fwrite(text, 1, written, stdout);
            free(text);
        }
    }

    yyjson_mut_doc_free(doc);
    return 0;
}
