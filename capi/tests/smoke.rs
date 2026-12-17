use fenriir::{
    FenriirBuffer, FenriirError, FenriirFileType, fenriir_archive_entry_count, fenriir_archive_entry_name,
    fenriir_archive_entry_size, fenriir_archive_free, fenriir_archive_key, fenriir_archive_open,
    fenriir_archive_open_borrowed, fenriir_archive_read, fenriir_buffer_free, fenriir_decode, fenriir_from_json,
    fenriir_set_allocator, fenriir_set_panic_handler, fenriir_to_json,
};
use std::ptr;

/// How many of the archive's entries are maps.
const MAPS: usize = 3;

/// A 2x2 map as a pre-3.x editor wrote it (`legacy`, no magic) or as 3.0 does (with its magic).
fn a_map(legacy: bool) -> Vec<u8> {
    use fenriir_core::rpg::{bytes::Bytes, map::Map};

    let tiles: Vec<u8> = (0..2u32 * 2 * 3).flat_map(|tile| (tile * 7).to_le_bytes()).collect();
    Map {
        is_utf8: false,
        legacy,
        version: 0x64,
        unknown2: 0x65,
        unknown3: Bytes::default(),
        tileset_id: 1,
        width: 2,
        height: 2,
        unknown4: None,
        layers: 3,
        tiles: Bytes::from(tiles.as_slice()),
        events: Vec::new(),
    }
    .dump()
}

/// A small Wolf 3.00 archive: three plain maps and a file that is not one, built with the same
/// builder the library repacks games with and keyed with the built-in 3.00 key, so the C API has
/// to find it on its own.
fn archive_bytes() -> Vec<u8> {
    use fenriir_core::dxa::{builder::Builder, detect::key_for, header::Generation};

    let map = a_map(false);
    let mut builder = Builder::new(Generation::V8)
        .key(key_for(0x12C).expect("a built-in 3.00 key").key)
        .crypt_version(0x12C);
    for index in 0..MAPS {
        builder
            .insert(format!("MapData/{index:03}.mps").as_bytes(), map.clone())
            .expect("inserting");
    }
    builder.insert(b"Readme.txt", b"not a map".to_vec()).expect("inserting");
    builder.finish().expect("building the archive")
}

/// What a buffer holds, then freed - the shape every caller of this API has to follow.
unsafe fn take(buffer: FenriirBuffer) -> Vec<u8> {
    let out = if buffer.data.is_null() {
        Vec::new()
    } else {
        unsafe { std::slice::from_raw_parts(buffer.data, buffer.len) }.to_vec()
    };
    unsafe { fenriir_buffer_free(buffer) };
    out
}

#[test]
fn a_null_input_is_refused_rather_than_dereferenced() {
    let mut error = FenriirError::Ok;

    let archive = unsafe { fenriir_archive_open(ptr::null(), 0, ptr::null(), ptr::null(), 0, &raw mut error) };
    assert!(archive.is_null());
    assert_eq!(error, FenriirError::NullArgument);

    let buffer = unsafe { fenriir_to_json(ptr::null(), 0, FenriirFileType::Map as i32, &raw mut error) };
    assert!(buffer.data.is_null());
    assert_eq!(error, FenriirError::NullArgument);

    // Freeing nothing, and a null archive, are both fine.
    unsafe { fenriir_buffer_free(buffer) };
    unsafe { fenriir_archive_free(ptr::null_mut()) };
}

#[test]
fn a_borrowed_archive_reads_the_callers_bytes_in_place() {
    let bytes = archive_bytes();
    let mut error = FenriirError::WolfMalformed;
    let archive = unsafe {
        fenriir_archive_open_borrowed(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error)
    };
    assert!(!archive.is_null());
    assert_eq!(error, FenriirError::Ok);
    assert_eq!(unsafe { fenriir_archive_entry_count(archive) }, MAPS + 1);
    let read = unsafe { take(fenriir_archive_read(archive, 0, &raw mut error)) };
    assert_eq!(error, FenriirError::Ok);
    assert!(!read.is_empty());
    unsafe { fenriir_archive_free(archive) };
    // Only now may the input go.
    drop(bytes);
}

#[test]
fn an_archive_opens_lists_and_reads() {
    let bytes = archive_bytes();

    let mut error = FenriirError::WolfMalformed;
    let archive =
        unsafe { fenriir_archive_open(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error) };

    assert!(!archive.is_null());
    assert_eq!(error, FenriirError::Ok);

    // The input is copied, so dropping it must not disturb the archive.
    drop(bytes);

    let count = unsafe { fenriir_archive_entry_count(archive) };
    assert_eq!(count, MAPS + 1, "entry count");

    let mut key_len = 0;
    let key = unsafe { fenriir_archive_key(archive, &raw mut key_len) };
    assert!(!key.is_null() && key_len > 0, "the archive resolved to a key");

    let mut read = 0;
    for index in 0..count {
        let mut name_len = 0;
        let name = unsafe { fenriir_archive_entry_name(archive, index, &raw mut name_len) };
        assert!(!name.is_null(), "entry {index} has a name");

        let name = unsafe { std::slice::from_raw_parts(name, name_len) };
        if !name.to_ascii_lowercase().ends_with(b".mps") {
            continue;
        }

        let size = unsafe { fenriir_archive_entry_size(archive, index) };
        let bytes = unsafe { take(fenriir_archive_read(archive, index, &raw mut error)) };

        assert_eq!(error, FenriirError::Ok);
        assert_eq!(bytes.len() as u64, size, "entry {index} read short");
        read += 1;
    }
    assert_eq!(read, MAPS, "maps read");

    // Past the end is an error, not a crash.
    let past = unsafe { fenriir_archive_read(archive, count, &raw mut error) };
    assert!(past.data.is_null());
    assert_eq!(error, FenriirError::OutOfRange);
    unsafe { fenriir_buffer_free(past) };

    unsafe { fenriir_archive_free(archive) };
}

#[test]
fn a_map_goes_to_json_and_back_to_the_same_bytes() {
    let bytes = archive_bytes();

    let mut error = FenriirError::Ok;
    let archive =
        unsafe { fenriir_archive_open(bytes.as_ptr(), bytes.len(), ptr::null(), ptr::null(), 0, &raw mut error) };
    assert!(!archive.is_null());

    let count = unsafe { fenriir_archive_entry_count(archive) };
    let map_index = (0..count)
        .find(|index| {
            let mut len = 0;
            let name = unsafe { fenriir_archive_entry_name(archive, *index, &raw mut len) };
            let name = unsafe { std::slice::from_raw_parts(name, len) };
            name.to_ascii_lowercase().ends_with(b".mps")
        })
        .expect("a map in the archive");

    let raw = unsafe { take(fenriir_archive_read(archive, map_index, &raw mut error)) };
    assert_eq!(error, FenriirError::Ok);

    let json = unsafe {
        take(fenriir_to_json(
            raw.as_ptr(),
            raw.len(),
            FenriirFileType::Map as i32,
            &raw mut error,
        ))
    };
    assert_eq!(error, FenriirError::Ok);
    assert!(json.starts_with(b"{"), "JSON came back");

    let written = unsafe {
        take(fenriir_from_json(
            json.as_ptr(),
            json.len(),
            FenriirFileType::Map as i32,
            0,
            &raw mut error,
        ))
    };
    assert_eq!(error, FenriirError::Ok);

    // The map was not encrypted or packed, so the decoded form is what came out of the archive.
    assert_eq!(written, raw, "a map survived the round trip through the C API");

    unsafe { fenriir_archive_free(archive) };
}

#[test]
fn a_database_is_refused_by_the_single_file_entry_point() {
    // It needs both halves, so it has its own function; asking for it here is an error rather
    // than a silent half-answer.
    for file_type in [
        FenriirFileType::Database,
        FenriirFileType::Project,
        FenriirFileType::TilesetData,
    ] {
        let mut error = FenriirError::Ok;
        let input = [0x01u8, 0x50, 0x00];
        let buffer = unsafe { fenriir_to_json(input.as_ptr(), input.len(), file_type as i32, &raw mut error) };
        assert!(buffer.data.is_null());
        assert_eq!(error, FenriirError::OutOfRange);
        unsafe { fenriir_buffer_free(buffer) };
    }
}

#[test]
fn an_old_encrypted_map_goes_to_json_and_back_to_its_decoded_bytes() {
    // Wolf 2.x puts a 20-byte crypt header where the magic is and encrypts the rest; byte 1 of it
    // being 0x50 (the Wolf Pro marker) must not matter.
    let header: [u8; 20] = [
        0x9A, 0x50, 0x42, 0x77, 0x05, 0x28, 0x00, 0x31, 0x00, 0xD3, 0x30, 0x56, 0x71, 0x6B, 0x02, 0x3D, 0x1F, 0x44,
        0x24, 0x51,
    ];
    let decoded = a_map(true);
    let mut body = decoded.clone();
    fenriir_core::crypt::datadecrypt::v2_0::encrypt(&mut body, [header[0], header[3], header[9]]);
    let raw = [header.as_slice(), body.as_slice()].concat();

    let mut error = FenriirError::WolfMalformed;
    let json = unsafe {
        take(fenriir_to_json(
            raw.as_ptr(),
            raw.len(),
            FenriirFileType::Map as i32,
            &raw mut error,
        ))
    };
    assert_eq!(error, FenriirError::Ok);
    assert!(json.starts_with(b"{"), "JSON came back");

    let written = unsafe {
        take(fenriir_from_json(
            json.as_ptr(),
            json.len(),
            FenriirFileType::Map as i32,
            0,
            &raw mut error,
        ))
    };
    assert_eq!(error, FenriirError::Ok);
    assert_eq!(written, decoded, "an old map came back as its decoded bytes");

    let direct = unsafe {
        take(fenriir_decode(
            raw.as_ptr(),
            raw.len(),
            FenriirFileType::Map as i32,
            -1,
            &raw mut error,
        ))
    };
    assert_eq!(error, FenriirError::Ok);
    assert_eq!(direct, decoded, "fenriir_decode undid the old wrapper");
}

#[test]
fn missing_runtime_callbacks_are_refused() {
    unsafe {
        assert!(!fenriir_set_allocator(None, None));
        fenriir_set_panic_handler(None);
    }
}
