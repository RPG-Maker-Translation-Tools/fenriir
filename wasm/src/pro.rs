//! Wolf Pro: the keys hidden in a game's own files, and undoing the protection on its data files.
//!
//! ```js
//! const { version, key, proKey } = api.proDxarcKey(carrier);
//! ```

use crate::{
    data::FileType,
    error::Result,
    js::{bytes, object},
};
use fenriir::{
    pro::{self, ProVersion, unprotect},
    rpg::coder::FileType as CoderFileType,
};
use wasm_bindgen::prelude::*;

/// The scheme's name, which is the generation of Wolf Pro a file belongs to.
const fn version_name(version: ProVersion) -> &'static str {
    match version {
        ProVersion::V1 => "v1",
        ProVersion::V2 => "v2",
        ProVersion::Cc2 => "cc2",
        ProVersion::V35 => "v35",
    }
}

/// Recover a Wolf Pro game's archive key from its carrier file - one of `Game`, `List`, `Data2`,
/// `GameFile` or `BasicData2` (any extension) in the game's data folder.
///
/// Pass the key to the
/// `Archive` constructor in its `extraKeys`; when there is a `proKey`, as one array holding the
/// key, a zero byte and the `proKey`.
///
/// Returns:
///
/// - `version`: which scheme produced the key - `"v1"` (the archive key sampled straight out of
///   the carrier), `"v2"` (the AES-based generation), `"cc2"` (the ChaCha20 generation, whose key
///   comes from the carrier's size alone) or `"v35"`;
/// - `cryptVersion`: the crypt version the game's archives declare;
/// - `key`: the key string;
/// - `proKey`: the four extra bytes Pro v2 appends after the key's NUL, or `undefined`.
#[wasm_bindgen(js_name = proDxarcKey, unchecked_return_type = "ProArchiveKey")]
pub fn pro_dxarc_key(mut carrier: Vec<u8>) -> Result<JsValue> {
    let key = pro::dxarc_key(&mut carrier)?;

    Ok(object([
        ("version", version_name(key.version).into()),
        ("cryptVersion", key.crypt_version.into()),
        ("key", bytes(key.key.as_slice())),
        (
            "proKey",
            key.pro_key.as_ref().map_or(JsValue::UNDEFINED, |key| bytes(key)),
        ),
    ]))
}

/// Recover a game's protection key from its `BasicData/Game.dat`: `{ version, key }`. Which scheme
/// applies is read off the file.
///
/// Wolf 3.5 stores only a hash of its key, which fails with code `ProNotRecoverable`.
#[wasm_bindgen(js_name = proProtectionKey, unchecked_return_type = "ProtectionKey")]
pub fn pro_protection_key(mut game_dat: Vec<u8>) -> Result<JsValue> {
    let (version, key) = pro::protection_key(&mut game_dat)?;

    Ok(object([
        ("version", version_name(version).into()),
        ("key", bytes(&key)),
    ]))
}

/// Whether `key` looks like a real protection key rather than Wolf 3.5's "not possible" marker.
#[wasm_bindgen(js_name = proValidateProtectionKey)]
pub fn pro_validate_protection_key(key: &[u8]) -> bool {
    pro::validate_protection_key(key)
}

/// What a Pro v1 file is, which decides how its magic is put back.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnprotectKind {
    /// `Game.dat`, which needs two bytes swapped and its size field rewritten.
    GameDat,
    /// `CommonEvent.dat`, which needs one byte of its magic put back.
    CommonEvent,
    /// Everything else.
    Other,
}

impl From<UnprotectKind> for unprotect::Kind {
    fn from(kind: UnprotectKind) -> Self {
        match kind {
            UnprotectKind::GameDat => Self::GameDat,
            UnprotectKind::CommonEvent => Self::CommonEvent,
            UnprotectKind::Other => Self::Other,
        }
    }
}

/// Pro v1: decrypt a data file, drop the embedded key, and put its real magic back.
///
/// Returns
/// `{ data, projectSeed }`, where `projectSeed` is what the paired `.project` needs for
/// `proUnprotectV1Project` - a sign-extended byte, widened to 32 bits.
#[wasm_bindgen(js_name = proUnprotectV1Dat, unchecked_return_type = "Unprotected")]
pub fn pro_unprotect_v1_dat(mut data: Vec<u8>, kind: UnprotectKind) -> Result<JsValue> {
    let (bytes_out, seed) = unprotect::v1_dat(&mut data, kind.into())?;

    Ok(object([("data", bytes(&bytes_out)), ("projectSeed", seed.into())]))
}

/// Pro v1: undo a `.project` file's XOR, given the seed its `.dat` yielded.
#[wasm_bindgen(js_name = proUnprotectV1Project)]
pub fn pro_unprotect_v1_project(mut data: Vec<u8>, seed: u32) -> Vec<u8> {
    unprotect::v1_project(&mut data, seed);
    data
}

/// Wolf 3.5: undo a `.project` file's XOR, which always uses seed zero.
#[wasm_bindgen(js_name = proUnprotectV35Project)]
pub fn pro_unprotect_v35_project(mut data: Vec<u8>) -> Vec<u8> {
    unprotect::v35_project(&mut data);
    data
}

/// Wolf 3.5: decrypt a protected data file. `fileType` selects the salt and the magic (`Game.dat`,
/// `CommonEvent.dat`, a database or a tileset; a map or `.project` is treated as a database).
#[wasm_bindgen(js_name = proUnprotectV35Dat)]
pub fn pro_unprotect_v35_dat(mut data: Vec<u8>, file_type: FileType) -> Result<Vec<u8>> {
    Ok(unprotect::v35_dat(
        &mut data,
        CoderFileType::from(file_type).pro_v3_kind(),
    )?)
}

/// Rewrite the size field a `Game.dat` carries, after its length changed from `oldSize`.
#[wasm_bindgen(js_name = proGameDatUpdateSize)]
pub fn pro_game_dat_update_size(mut data: Vec<u8>, old_size: u32) -> Result<Vec<u8>> {
    unprotect::game_dat_update_size(&mut data, old_size)?;
    Ok(data)
}
