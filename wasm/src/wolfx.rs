#![allow(
    clippy::missing_const_for_fn,
    reason = "wasm-bindgen exports cannot be const functions."
)]
//! `.wolfx` files: cracking their keys out of a game's own event scripts, and the primitives that
//! needs.

#![allow(
    clippy::missing_errors_doc,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::must_use_candidate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::use_self,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
use crate::{
    data::Decoded,
    error::{Failure, Result},
    js::{number, object},
};
use fenriir::{
    rpg::{bytes::Bytes, coder::FileType as CoderFileType, common_events::CommonEvents, map::Map},
    wolfx::{self, Cracked as WolfxCracked, DECRYPT_BLOB_SIZE, Dictionary as WolfxDictionary, STATIC_BLOB_SIZE},
};
use serde::Serialize;
use serde_wasm_bindgen::Serializer;
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;

/// Every key and variable value a game ever assigns - what cracking a `.wolfx` file searches.
/// Call `free()` when done.
#[wasm_bindgen]
pub struct Dictionary {
    inner: WolfxDictionary,
    // Files in one game usually share their parameters, so the last set that worked is tried first.
    hint: Option<WolfxCracked>,
}

impl Dictionary {
    /// Record every value a map's pages or the common events assign, and every `.wolfx` key they set.
    pub(crate) fn harvest(&mut self, decoded: &Decoded) -> Result<()> {
        let mut cursor = decoded.cursor();
        match decoded.file_type() {
            CoderFileType::Map => {
                let map = Map::parse(&mut cursor)?;
                self.inner.harvest(
                    map.events
                        .iter()
                        .flat_map(|event| &event.pages)
                        .flat_map(|page| &page.commands),
                );
            }
            CoderFileType::CommonEvent => {
                let events = CommonEvents::parse(&mut cursor)?;
                self.inner
                    .harvest(events.events.iter().flat_map(|event| &event.commands));
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct DictionaryObject<'a> {
    keys: Vec<Bytes<'a>>,
    #[serde(rename = "stringValues")]
    string_values: BTreeMap<String, Vec<Bytes<'a>>>,
    #[serde(rename = "intValues")]
    int_values: BTreeMap<String, Vec<u32>>,
}

#[wasm_bindgen]
impl Dictionary {
    /// An empty dictionary that still tries the empty key, as UberWolf's default entry does.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Dictionary {
        Self {
            inner: WolfxDictionary::new(),
            hint: None,
        }
    }

    /// Record a `.wolfx` key a `SetWolfxKey` command sets.
    #[wasm_bindgen(js_name = addKey)]
    pub fn add_key(&mut self, key: &[u8]) {
        self.inner.keys.insert(key.to_vec());
    }

    /// Record a value assigned to string variable `index`.
    #[wasm_bindgen(js_name = addString)]
    pub fn add_string(&mut self, index: u32, value: &[u8]) {
        self.inner
            .string_values
            .entry(index)
            .or_default()
            .insert(value.to_vec());
    }

    /// Record a value assigned to numeric variable `index`.
    #[wasm_bindgen(js_name = addInt)]
    pub fn add_int(&mut self, index: u32, value: u32) {
        self.inner.int_values.entry(index).or_default().insert(value);
    }

    /// Walk the commands of a map or a common-event file, recording every value assigned to a
    /// variable and every `.wolfx` key set. Files of other types are skipped. Call it for every
    /// script of a game to build the dictionary cracking needs.
    #[wasm_bindgen(js_name = addFile)]
    pub fn add_file(&mut self, decoded: &Decoded) -> Result<()> {
        self.harvest(decoded)
    }

    /// How much the dictionary holds: `{ keys, stringVariables, stringValues, intVariables,
    /// intValues }` - the variables with at least one recorded value, and the values across them.
    #[wasm_bindgen(unchecked_return_type = "DictionaryCounts")]
    pub fn counts(&self) -> JsValue {
        let inner = &self.inner;
        object([
            ("keys", number(inner.keys.len() as u64)),
            ("stringVariables", number(inner.string_values.len() as u64)),
            (
                "stringValues",
                number(inner.string_values.values().map(|values| values.len() as u64).sum()),
            ),
            ("intVariables", number(inner.int_values.len() as u64)),
            (
                "intValues",
                number(inner.int_values.values().map(|values| values.len() as u64).sum()),
            ),
        ])
    }

    /// The dictionary as `{ keys, stringValues, intValues }`: the keys, and each variable's index
    /// (as a property name) mapped to its values. Text is a string when it is valid UTF-8 and an array of byte values
    /// when not.
    #[wasm_bindgen(js_name = toObject, unchecked_return_type = "DictionaryObject")]
    pub fn to_object(&self) -> Result<JsValue> {
        let inner = &self.inner;
        let object = DictionaryObject {
            keys: inner.keys.iter().map(|key| Bytes::from(key.as_slice())).collect(),
            string_values: inner
                .string_values
                .iter()
                .map(|(index, values)| {
                    (
                        index.to_string(),
                        values.iter().map(|value| Bytes::from(value.as_slice())).collect(),
                    )
                })
                .collect(),
            int_values: inner
                .int_values
                .iter()
                .map(|(index, values)| (index.to_string(), values.iter().copied().collect()))
                .collect(),
        };

        Ok(object.serialize(&Serializer::new().serialize_maps_as_objects(true))?)
    }

    /// Crack a `.wolfx` file by searching the dictionary for the parameters that open it.
    ///
    /// The dictionary remembers the parameters of the last file it cracked and tries them first -
    /// files in one game usually share theirs, so the second and later ones take one attempt each.
    /// Throws code `WolfxNoKey` when nothing in the dictionary works.
    pub fn crack(&mut self, enc: &[u8]) -> Result<Cracked> {
        let cracked = wolfx::crack(enc, &self.inner, self.hint.as_ref())?;
        self.hint = Some(cracked.clone());
        Ok(Cracked { inner: cracked })
    }
}

impl Default for Dictionary {
    fn default() -> Self {
        Self::new()
    }
}

// -------------------------------------------------------------------------------- cracking

/// A decrypted `.wolfx` file and the parameters that opened it. Call `free()` when done.
#[wasm_bindgen]
pub struct Cracked {
    inner: WolfxCracked,
}

#[wasm_bindgen]
impl Cracked {
    /// The decrypted payload, which is what a tool writes to disk.
    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> Vec<u8> {
        self.inner.payload().to_vec()
    }

    /// Where the payload starts within the whole decrypted buffer.
    #[wasm_bindgen(getter, js_name = dataOffset)]
    pub fn data_offset(&self) -> usize {
        self.inner.data_offset
    }

    /// The key that opened the file.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.inner.key.clone()
    }

    /// The magic string that opened the file; empty when it wanted none.
    #[wasm_bindgen(getter, js_name = magicStr)]
    pub fn magic_str(&self) -> Vec<u8> {
        self.inner.magic_str.clone()
    }

    /// The magic number that opened the file; zero when it wanted none.
    #[wasm_bindgen(getter, js_name = magicInt)]
    pub fn magic_int(&self) -> u32 {
        self.inner.magic_int
    }
}

/// Decrypt a `.wolfx` file with known parameters: its key, the magic string and the magic number.
#[wasm_bindgen(js_name = wolfxDecrypt)]
pub fn wolfx_decrypt(enc: &[u8], key: &[u8], magic_str: &[u8], magic_int: u32) -> Result<Cracked> {
    Ok(Cracked {
        inner: wolfx::decrypt(enc, key, magic_str, magic_int)?,
    })
}

// ------------------------------------------------------------------------------- primitives

fn static_blob_arg(blob: &[u8]) -> Result<&[u8; STATIC_BLOB_SIZE]> {
    blob.try_into()
        .map_err(|_| Failure::invalid(&format!("a static blob is {STATIC_BLOB_SIZE} bytes")))
}

/// The 32-bit FNV-1 hash `.wolfx` files use.
#[wasm_bindgen(js_name = wolfxFnv1)]
pub fn wolfx_fnv1(data: &[u8]) -> u32 {
    wolfx::fnv1(data)
}

/// Derive the 64-byte static blob from a key.
#[wasm_bindgen(js_name = wolfxStaticBlob)]
pub fn wolfx_static_blob(key: &[u8]) -> Vec<u8> {
    wolfx::static_blob(key).to_vec()
}

/// Derive the 256-byte decrypt blob from a seed and a static blob.
#[wasm_bindgen(js_name = wolfxDecryptBlob)]
pub fn wolfx_decrypt_blob(seed: u32, static_blob: &[u8]) -> Result<Vec<u8>> {
    let blob: [u8; DECRYPT_BLOB_SIZE] = wolfx::decrypt_blob(seed, static_blob_arg(static_blob)?);
    Ok(blob.to_vec())
}

/// Where a `.wolfx` file's data starts, as a function of its static blob.
#[wasm_bindgen(js_name = wolfxDataOffset)]
pub fn wolfx_data_offset(static_blob: &[u8]) -> Result<usize> {
    Ok(wolfx::data_offset(static_blob_arg(static_blob)?))
}

/// Whether a payload matches its five-byte checksum.
#[wasm_bindgen(js_name = wolfxValidateChecksum)]
pub fn wolfx_validate_checksum(payload: &[u8], checksum: &[u8]) -> Result<bool> {
    let checksum: &[u8; 5] = checksum
        .try_into()
        .map_err(|_| Failure::invalid("a checksum is 5 bytes"))?;
    Ok(wolfx::validate_checksum(payload, checksum))
}
