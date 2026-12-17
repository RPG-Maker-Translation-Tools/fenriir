//! Drives the C API the way a C caller does. The raw input is tried as an archive, as every data file type and as JSON.

use core::slice;
use fenriir_capi::*;
use std::hint::black_box;

const KEYS: [&[u8]; 3] = [b"fenriir-v5-test-key", b"fenriir-v6-test-key", b"fenriir-v8-test-key"];

fn main() {
    afl::fuzz!(|data: &[u8]| run(data));
}

/// Frees a returned buffer, reading it first so the sanitizer checks the pointer and length.
fn take(buffer: FenriirBuffer) {
    if !buffer.data.is_null() {
        // SAFETY: a returned buffer holds `len` bytes.
        let bytes = unsafe { slice::from_raw_parts(buffer.data, buffer.len) };
        black_box(bytes.iter().fold(0u8, |sum, &byte| sum ^ byte));
    }
    // SAFETY: the buffer came from the library and is freed once.
    unsafe { fenriir_buffer_free(buffer) };
}

#[allow(clippy::similar_names, clippy::too_many_lines)]
fn run(data: &[u8]) {
    let (bytes, len) = (data.as_ptr(), data.len());
    let mut error = FenriirError::Ok;
    let option_byte = data.last().copied().unwrap_or(0);
    let flags = u32::from(option_byte & 3);
    // SAFETY (all blocks here): the input is live for each call, out-pointers are live locals, and each handle is freed
    // once.
    unsafe {
        archive(data);
        let proj_key = data
            .first()
            .zip(data.get(1))
            .map_or(-1, |(&lo, &hi)| i32::from(u16::from_le_bytes([lo, hi])));
        for file_type in 0..6 {
            let key = if file_type == FenriirFileType::Project as i32 && (option_byte & 4 != 0) {
                proj_key
            } else {
                -1
            };
            let decoded = fenriir_decoded_load(bytes, len, file_type, key, &raw mut error);
            if !decoded.is_null() {
                let mut payload_len = 0;
                let payload = fenriir_decoded_payload(decoded, &raw mut payload_len);
                take(fenriir_decoded_encode(decoded, payload, payload_len, &raw mut error));
                // A payload of another length: accepted or refused, never a crash.
                take(fenriir_decoded_encode(
                    decoded,
                    payload,
                    payload_len / 2,
                    &raw mut error,
                ));
                take(fenriir_decoded_to_json(decoded, &raw mut error));
                take(fenriir_commands_json(decoded, &raw mut error));
                fenriir_decoded_free(decoded);
            }
            take(fenriir_from_json(bytes, len, file_type, flags, &raw mut error));
        }

        // Database pair split (same convention as `wolf.rs`).
        if let Some((files, &[low, high])) = data.split_last_chunk::<2>() {
            let (dat, project) = files.split_at(usize::from(u16::from_le_bytes([low, high])).min(files.len()));
            take(fenriir_database_to_json(
                dat.as_ptr(),
                dat.len(),
                project.as_ptr(),
                project.len(),
                &raw mut error,
            ));
        }
        take(fenriir_database_from_json(
            bytes,
            len,
            flags & 1 != 0,
            flags,
            &raw mut error,
        ));

        // Saves.
        take(fenriir_save_to_json(bytes, len, &raw mut error));
        take(fenriir_save_from_json(bytes, len, &raw mut error));
        take(fenriir_save_payload(bytes, len, &raw mut error));

        // Pro and WolfX.
        let mut pro_key = core::mem::MaybeUninit::<FenriirProArchiveKey>::uninit();
        let _ = fenriir_pro_dxarc_key(bytes, len, pro_key.as_mut_ptr(), &raw mut error);
        let mut pro_ver = FenriirProVersion::V1;
        take(fenriir_pro_protection_key(bytes, len, &raw mut pro_ver, &raw mut error));
        let mut seed = 0u32;
        let unprotect_kind = match flags % 3 {
            0 => FenriirUnprotectKind::GameDat as i32,
            1 => FenriirUnprotectKind::CommonEvent as i32,
            _ => FenriirUnprotectKind::Other as i32,
        };
        take(fenriir_pro_unprotect_v1_dat(
            bytes,
            len,
            unprotect_kind,
            &raw mut seed,
            &raw mut error,
        ));
        take(fenriir_pro_unprotect_v35_dat(
            bytes,
            len,
            i32::from(option_byte % 6),
            &raw mut error,
        ));
        let dict = fenriir_dictionary_new();
        if !dict.is_null() {
            if !data.is_empty() {
                let sample_len = data.len().min(16);
                let _ = fenriir_dictionary_add_key(dict, bytes, sample_len, &raw mut error);
                let _ = fenriir_dictionary_add_string(dict, 0, bytes, sample_len, &raw mut error);
                let _ = fenriir_dictionary_add_int(dict, 0, u32::from(data[0]));
            }
            let cracked = fenriir_wolfx_crack(bytes, len, dict, core::ptr::null(), &raw mut error);
            if !cracked.is_null() {
                fenriir_cracked_free(cracked);
            }
            fenriir_dictionary_free(dict);
        }
        let sample_len = len.min(16);
        let cracked = fenriir_wolfx_decrypt(
            bytes,
            len,
            bytes,
            sample_len,
            bytes,
            sample_len,
            u32::from(option_byte),
            &raw mut error,
        );
        if !cracked.is_null() {
            fenriir_cracked_free(cracked);
        }
    }
}

/// Only the FFI surface: lookups, out-of-range indices, reads and the builder setters. What an archive holds is
/// checked by the `archive` target.
unsafe fn archive(data: &[u8]) {
    /// Bounds the work a single input can cost.
    const MAX_ENTRIES: usize = 16;
    const MAX_TOTAL: u64 = 1 << 20;

    let key_pointers = KEYS.map(<[u8]>::as_ptr);
    let key_lens = KEYS.map(<[u8]>::len);
    let mut error = FenriirError::Ok;
    // SAFETY: as in `run`; the key arrays hold `KEYS.len()` entries.
    unsafe {
        let archive = fenriir_archive_open(
            data.as_ptr(),
            data.len(),
            key_pointers.as_ptr(),
            key_lens.as_ptr(),
            KEYS.len(),
            &raw mut error,
        );
        assert_eq!(archive.is_null(), error != FenriirError::Ok);
        if archive.is_null() {
            return;
        }
        let count = fenriir_archive_entry_count(archive);
        let mut small = count <= MAX_ENTRIES;
        let mut total_size = 0u64;
        for index in 0..count.min(MAX_ENTRIES) {
            let mut name_len = 0;
            let name = fenriir_archive_entry_name(archive, index, &raw mut name_len);
            if !name.is_null() {
                black_box(slice::from_raw_parts(name, name_len).last());
            }
            let size = fenriir_archive_entry_size(archive, index);
            total_size = total_size.saturating_add(size);
            if total_size > MAX_TOTAL {
                small = false;
                break;
            }
            take(fenriir_archive_read(archive, index, &raw mut error));
            take(fenriir_archive_read_raw(archive, index, &raw mut error));
        }
        // One past the end is an error, not a read.
        take(fenriir_archive_read(archive, count, &raw mut error));
        assert_eq!(error, FenriirError::OutOfRange);
        assert!(fenriir_archive_entry_name(archive, count, core::ptr::null_mut()).is_null());

        if small {
            let builder = fenriir_archive_rebuild(archive, &raw mut error);
            if !builder.is_null() {
                let option_byte = data.last().copied().unwrap_or(0);
                let mut options = core::mem::MaybeUninit::<FenriirEncodeOptions>::uninit();
                if fenriir_builder_get_options(builder, options.as_mut_ptr()) {
                    let mut options = options.assume_init();
                    options.press = option_byte & 1 != 0;
                    options.max_press = option_byte & 2 != 0;
                    options.always_huffman = option_byte & 4 != 0;
                    fenriir_builder_set_options(builder, &raw const options);
                }
                // Every crypt version the format has: none, ChaCha20, and each of Wolf's own layers.
                const CRYPT_VERSIONS: [u16; 9] = [0, 0x64, 0xC8, 0x12C, 0x14B, 0x15E, 1000, 1010, 1020];
                fenriir_builder_set_crypt_version(builder, CRYPT_VERSIONS[usize::from(option_byte >> 4) % 9]);
                // Entry names are bytes; the first half of the input names the new file, the rest fills it.
                let (path, content) = data.split_at(data.len().min(64) / 2);
                let _ = fenriir_builder_insert(
                    builder,
                    path.as_ptr(),
                    path.len(),
                    content.as_ptr(),
                    content.len().min(4096),
                    &raw mut error,
                );
                let _ =
                    fenriir_builder_replace(builder, path.as_ptr(), path.len(), core::ptr::null(), 0, &raw mut error);
                let times = [0u64; 3];
                let _ = fenriir_builder_set_entry_meta(
                    builder,
                    path.as_ptr(),
                    path.len(),
                    0,
                    times.as_ptr(),
                    &raw mut error,
                );
                // Consumes the builder.
                take(fenriir_builder_finish(builder, &raw mut error));
            }
        }
        fenriir_archive_free(archive);
    }
}
