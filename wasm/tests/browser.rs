#![cfg(target_arch = "wasm32")]

mod common;

use fenriir_wasm::Archive;
use js_sys::Uint8Array;
use wasm_bindgen::JsCast;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen_test]
fn archive_entries_expose_paths_as_byte_arrays() {
    let archive = Archive::new(common::wolf_archive(0x14B), None).unwrap();
    let entry = archive.entries().get(0);

    assert!(common::get(&entry, "path").is_instance_of::<Uint8Array>());
}
