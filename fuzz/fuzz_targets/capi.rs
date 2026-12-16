//! Drives the C API the way a C caller does. The raw input is tried as an archive, as every data file type, as JSON
//! and as a compressed stream.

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

        take(fenriir_lzss_decode(bytes, len, &raw mut error));
        take(fenriir_huffman_decode(bytes, len, &raw mut error));
    }
}

unsafe fn archive(data: &[u8]) {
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
        const MAX_SIZE: u64 = 1 << 22;
        const MAX_TOTAL: u64 = 8 << 20;
        let count = fenriir_archive_entry_count(archive);
        let mut small = count <= 256;
        let mut total_size = 0u64;
        for index in 0..count.min(256) {
            let mut name_len = 0;
            let name = fenriir_archive_entry_name(archive, index, &raw mut name_len);
            if !name.is_null() {
                black_box(slice::from_raw_parts(name, name_len).last());
            }
            let size = fenriir_archive_entry_size(archive, index);
            total_size = total_size.saturating_add(size);
            if size > MAX_SIZE || total_size > MAX_TOTAL {
                small = false;
                continue;
            }
            take(fenriir_archive_read(archive, index, &raw mut error));
            take(fenriir_archive_read_raw(archive, index, &raw mut error));
        }
        if small {
            let builder = fenriir_archive_rebuild(archive, &raw mut error);
            if !builder.is_null() {
                // Consumes the builder.
                take(fenriir_builder_finish(builder, &raw mut error));
            }
        }
        fenriir_archive_free(archive);
    }
}
