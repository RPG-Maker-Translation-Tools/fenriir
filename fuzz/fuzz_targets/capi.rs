#![allow(clippy::wildcard_imports, reason = "The target exercises the complete C API.")]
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
    // SAFETY (all blocks here): the input is live for each call, out-pointers are live locals, and each handle is freed
    // once.
    unsafe {
        archive(data);
        for file_type in 0..6 {
            let decoded = fenriir_decoded_load(bytes, len, file_type, -1, &raw mut error);
            if !decoded.is_null() {
                let mut payload_len = 0;
                let payload = fenriir_decoded_payload(decoded, &raw mut payload_len);
                take(fenriir_decoded_encode(decoded, payload, payload_len, &raw mut error));
                take(fenriir_decoded_to_json(decoded, &raw mut error));
                take(fenriir_commands_json(decoded, &raw mut error));
                fenriir_decoded_free(decoded);
            }
            take(fenriir_from_json(
                bytes,
                len,
                file_type,
                u32::from(data.len().is_multiple_of(2)),
                &raw mut error,
            ));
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
        let count = fenriir_archive_entry_count(archive);
        let mut small = count <= 256;
        for index in 0..count.min(256) {
            let mut name_len = 0;
            let name = fenriir_archive_entry_name(archive, index, &raw mut name_len);
            if !name.is_null() {
                black_box(slice::from_raw_parts(name, name_len).last());
            }
            if fenriir_archive_entry_size(archive, index) > 1 << 22 {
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
