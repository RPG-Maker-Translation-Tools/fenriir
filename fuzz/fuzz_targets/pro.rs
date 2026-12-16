//! Wolf Pro unprotection and `.wolfx` decryption and cracking, run on the raw input.

use fenriir::{
    crypt::datadecrypt::v3_5::FileKind,
    pro::{self, unprotect},
    wolfx,
};

fn main() {
    afl::fuzz!(|data: &[u8]| run(data));
}

fn run(data: &[u8]) {
    // Every function decrypts in place, so each gets its own copy.
    let mut copy = data.to_vec();
    let mut reset = |work: &mut dyn FnMut(&mut Vec<u8>)| {
        copy.clear();
        copy.extend_from_slice(data);
        work(&mut copy);
    };
    reset(&mut |bytes| drop(pro::dxarc_key(bytes)));
    reset(&mut |bytes| drop(pro::protection_key(bytes)));
    reset(&mut |bytes| drop(unprotect::v1_dat(bytes, unprotect::Kind::GameDat)));
    reset(&mut |bytes| drop(unprotect::v1_dat(bytes, unprotect::Kind::CommonEvent)));
    reset(&mut |bytes| drop(unprotect::v1_dat(bytes, unprotect::Kind::Other)));
    for kind in [
        FileKind::GameDat,
        FileKind::CommonEvent,
        FileKind::DataBase,
        FileKind::TileSetData,
    ] {
        reset(&mut |bytes| drop(unprotect::v35_dat(bytes, kind)));
    }
    reset(&mut |bytes| unprotect::v35_project(bytes));

    // Options come from the last bytes without consuming them.
    let &[.., key_len, magic_len, magic_int] = data else {
        return;
    };
    reset(&mut |bytes| unprotect::v1_project(bytes, u32::from(magic_int)));
    reset(&mut |bytes| {
        let old_size = bytes.len() as u32;
        let _ = unprotect::game_dat_update_size(bytes, old_size ^ u32::from(magic_int));
    });
    let key = &data[..usize::from(key_len).min(data.len())];
    let magic = &data[..usize::from(magic_len).min(data.len())];
    let _ = wolfx::decrypt(data, key, magic, u32::from(magic_int));

    let mut dict = wolfx::Dictionary::new();
    dict.keys.insert(key.to_vec());
    dict.string_values.entry(0).or_default().insert(magic.to_vec());
    dict.int_values.entry(0).or_default().insert(u32::from(magic_int));
    if let Ok(cracked) = wolfx::crack(data, &dict, None) {
        let _ = wolfx::crack(data, &dict, Some(&cracked));
    }
}
