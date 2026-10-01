#![allow(
    clippy::missing_const_for_fn,
    reason = "wasm-bindgen exports cannot be const functions."
)]
//! Opened archives, key detection, and the table of keys Wolf ships with.

#![allow(
    clippy::float_cmp,
    reason = "Exact equality is required for round trips or generated wasm bindings."
)]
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
    builder::Builder,
    error::{Failure, Result},
    js::{byte_arrays, bytes, maybe_number, number, object},
};
use fenriir::dxa::{
    Archive as DxaArchive, Entry,
    detect::{self, Detected, KNOWN_KEYS, KnownKey},
    header::Generation as DxaGeneration,
};
use js_sys::{Array, BigUint64Array};
use wasm_bindgen::prelude::*;

/// Which DXA format generation an archive or a builder is.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Generation {
    /// DXA v1-v5.
    V5,
    /// DXA v6.
    V6,
    /// DXA v7-v8, which is what every Wolf 3.x game uses.
    V8,
}

impl From<DxaGeneration> for Generation {
    fn from(generation: DxaGeneration) -> Self {
        match generation {
            DxaGeneration::V5 => Self::V5,
            DxaGeneration::V6 => Self::V6,
            DxaGeneration::V8 => Self::V8,
        }
    }
}

impl From<Generation> for DxaGeneration {
    fn from(generation: Generation) -> Self {
        match generation {
            Generation::V5 => Self::V5,
            Generation::V6 => Self::V6,
            Generation::V8 => Self::V8,
        }
    }
}

/// An opened archive, indexed and ready to read files out of.
///
/// Opening indexes the whole directory tree, so a 43 MB game archive pays that once. The archive
/// owns a copy of the bytes it was opened from; call `free()` when done.
#[wasm_bindgen]
pub struct Archive {
    inner: DxaArchive<'static>,
    key: Vec<u8>,
    key_name: Option<&'static str>,
}

impl Archive {
    pub(crate) const fn dxa(&self) -> &DxaArchive<'static> {
        &self.inner
    }

    fn entry_at(&self, index: usize) -> Result<&Entry> {
        self.inner
            .entries()
            .get(index)
            .ok_or_else(|| Failure::out_of_range("entry index out of range"))
    }
}

/// Everything the file table records about one entry.
fn entry_object(entry: &Entry) -> JsValue {
    let head = entry.head();
    let (press, huff) = entry.compressed_sizes();

    object([
        ("path", bytes(&entry.path)),
        ("pathLossy", String::from_utf8_lossy(&entry.path).as_ref().into()),
        ("size", number(entry.size)),
        ("attributes", number(head.attributes)),
        ("times", BigUint64Array::from(&head.time[..]).into()),
        ("dataAddress", number(head.data_address)),
        ("pressSize", maybe_number(press)),
        ("huffSize", maybe_number(huff)),
    ])
}

#[wasm_bindgen]
impl Archive {
    /// Open an archive, working out its key.
    ///
    /// `extraKeys` - an array of `Uint8Array`s - are tried alongside the built-in Wolf keys, for
    /// an archive whose key is not one of the known ones. A Wolf Pro game's key is derived from a
    /// carrier file in its data folder: `proDxarcKey` recovers it.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: Vec<u8>, extra_keys: Option<Array>) -> Result<Archive> {
        let extra_owned = byte_arrays(extra_keys)?;

        let extra: Vec<&[u8]> = extra_owned.iter().map(Vec::as_slice).collect();
        let (inner, detected) = detect::open_owned(bytes, &extra)?;

        // A Pro archive opens only under one of the extra keys, so this finds a key.
        Ok(Archive {
            inner,
            key: detected.key().unwrap_or_default().to_vec(),
            key_name: match detected {
                Detected::Known(known) => Some(known.name),
                _ => None,
            },
        })
    }

    /// Open an archive with exactly this key, skipping detection.
    ///
    /// As in DxLib, the key string ends at its first NUL and at 63 bytes, but a Wolf Pro key's
    /// bytes past that NUL are still read: pass the key string, then - when it has one - a NUL and
    /// its four-byte Pro key.
    #[wasm_bindgen(js_name = withKey)]
    pub fn with_key(bytes: Vec<u8>, key: &[u8]) -> Result<Archive> {
        Ok(Archive {
            inner: DxaArchive::open_owned(bytes, key)?,
            key: key.to_vec(),
            key_name: None,
        })
    }

    /// Which DXA generation the archive is.
    #[wasm_bindgen(getter)]
    pub fn generation(&self) -> Generation {
        self.inner.generation().into()
    }

    /// The header's version field.
    #[wasm_bindgen(getter)]
    pub fn version(&self) -> u16 {
        self.inner.version()
    }

    /// Wolf's crypt version, from the high half of the header flags. 0 before Wolf 3.x.
    #[wasm_bindgen(getter, js_name = cryptVersion)]
    pub fn crypt_version(&self) -> u16 {
        self.inner.head().crypt_version()
    }

    /// The code page entry names are stored in: 932 for Shift-JIS, 0 before DXA v4.
    #[wasm_bindgen(getter, js_name = charCodeFormat)]
    pub fn char_code_format(&self) -> u32 {
        self.inner.char_code_format()
    }

    /// The offset the entries' data addresses are relative to.
    #[wasm_bindgen(getter, js_name = dataStart)]
    #[allow(clippy::cast_precision_loss)]
    pub fn data_start(&self) -> f64 {
        self.inner.data_start() as f64
    }

    /// How many files the archive holds.
    #[wasm_bindgen(getter, js_name = entryCount)]
    pub fn entry_count(&self) -> usize {
        self.inner.entries().len()
    }

    /// The name of the built-in key this archive turned out to use, if it was one of them.
    #[wasm_bindgen(getter, js_name = keyName)]
    pub fn key_name(&self) -> Option<String> {
        self.key_name.map(String::from)
    }

    /// The key the archive was opened with.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    /// Every file in the archive, in index order, as the objects `entry` returns.
    #[wasm_bindgen(unchecked_return_type = "EntryInfo[]")]
    pub fn entries(&self) -> Array {
        self.inner.entries().iter().map(entry_object).collect()
    }

    /// Everything the file table records about one file:
    ///
    /// - `path`: the path as a `Uint8Array`, in the archive's code page - often Shift-JIS, and
    ///   never transcoded here - and `pathLossy`, the same lossily decoded, for display;
    /// - `size`: its size once decompressed;
    /// - `attributes`: Win32 file attributes;
    /// - `times`: creation, last-access and last-write times as a `BigUint64Array` of Win32
    ///   `FILETIME`s, which are too large for a number to hold exactly;
    /// - `dataAddress`: where its data starts, relative to `dataStart`;
    /// - `pressSize` and `huffSize`: the compressed sizes when the file is LZ-compressed or
    ///   Huffman-coded (`huffSize` is DXA v8 only), otherwise `undefined`.
    #[wasm_bindgen(unchecked_return_type = "EntryInfo")]
    pub fn entry(&self, index: usize) -> Result<JsValue> {
        Ok(entry_object(self.entry_at(index)?))
    }

    /// Read one file out, decompressing and decrypting it.
    pub fn read(&self, index: usize) -> Result<Vec<u8>> {
        Ok(self.inner.read(self.entry_at(index)?)?)
    }

    /// Read one file exactly as the archive stores it - decrypted and decompressed, but keeping
    /// Wolf's anti-extraction notice, which `read` strips from `Game.dat` and the databases.
    /// `Builder.replace` puts the notice back by itself, so a repack does not need this.
    #[wasm_bindgen(js_name = readRaw)]
    pub fn read_raw(&self, index: usize) -> Result<Vec<u8>> {
        Ok(self.inner.read_raw(self.entry_at(index)?)?)
    }

    /// Turn the archive into a `Builder` that repacks it: same tables in the same order, same
    /// per-file keys, same compression decisions. Nothing changed means nothing changes.
    pub fn rebuild(&self) -> Result<Builder> {
        Ok(Builder::from_dxa(self.inner.rebuild()?))
    }
}

// ----------------------------------------------------------------------------------- detection

fn known_key_object(known: &KnownKey) -> JsValue {
    object([
        ("name", known.name.into()),
        ("cryptVersion", known.crypt_version.into()),
        ("generation", (Generation::from(known.generation) as u32).into()),
        ("key", bytes(known.key)),
    ])
}

/// Work out which key an archive needs, without opening it fully.
///
/// Takes the same `extraKeys` as the `Archive` constructor. Returns:
///
/// - `kind`: `"known"` for one of Wolf's own keys, `"custom"` for one of the extra keys, or
///   `"needsProKey"` for a Wolf Pro archive, whose key has to be derived from the game's carrier
///   file with `proDxarcKey`;
/// - `cryptVersion`: the crypt version the header declared, or 0 when it could not be read;
/// - `key`: the key that opens the archive - absent for `"needsProKey"`;
/// - `name`: the built-in key's name, for `"known"`.
#[wasm_bindgen(js_name = detect, unchecked_return_type = "Detected")]
pub fn detect_archive(input: &[u8], extra_keys: Option<Array>) -> Result<JsValue> {
    let extra_owned = byte_arrays(extra_keys)?;
    let extra: Vec<&[u8]> = extra_owned.iter().map(Vec::as_slice).collect();
    let detected = detect::detect(input, &extra)?;

    let (kind, name) = match &detected {
        Detected::Known(known) => ("known", JsValue::from_str(known.name)),
        Detected::Custom(_) => ("custom", JsValue::UNDEFINED),
        Detected::NeedsProKey { .. } => ("needsProKey", JsValue::UNDEFINED),
    };

    Ok(object([
        ("kind", kind.into()),
        ("cryptVersion", detect::crypt_version(input).unwrap_or(0).into()),
        ("key", detected.key().map_or(JsValue::UNDEFINED, bytes)),
        ("name", name),
    ]))
}

/// Read the crypt version a v8 archive declares, without needing a key. Only v8 stores its header
/// in the clear, so this fails for older archives.
#[wasm_bindgen(js_name = detectCryptVersion)]
pub fn detect_crypt_version(input: &[u8]) -> Result<u16> {
    Ok(detect::crypt_version(input)?)
}

/// Every key built into Wolf, or into a game known to use its own, as
/// `{ name, cryptVersion, generation, key }`.
#[wasm_bindgen(js_name = knownKeys, unchecked_return_type = "KnownKey[]")]
pub fn known_keys() -> Array {
    KNOWN_KEYS.iter().map(known_key_object).collect()
}

/// The built-in key for a non-zero crypt version, or `undefined` when there is none.
#[wasm_bindgen(js_name = keyFor, unchecked_return_type = "KnownKey | undefined")]
pub fn key_for(crypt_version: u16) -> JsValue {
    detect::key_for(crypt_version).map_or(JsValue::UNDEFINED, known_key_object)
}
