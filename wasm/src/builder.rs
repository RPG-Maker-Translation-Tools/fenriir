//! Writing archives: building one from scratch, or from an opened archive with changes.
//!
//! ```js
//! const builder = archive.rebuild();
//! builder.insert(new TextEncoder().encode("note.txt"), bytes);
//! const packed = builder.finish();
//! ```

use crate::{
    archive::Generation,
    error::{Failure, Result},
    js::{integer, options_or_default, to_model},
};
use fenriir::dxa::builder::{Builder as DxaBuilder, Options};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Partial options accepted from JavaScript: omitted or `undefined` properties keep Wolf's own
/// packer settings.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PartialEncodeOptions {
    press: Option<bool>,
    max_press: Option<bool>,
    always_huffman: Option<bool>,
    huffman_encode_kb: Option<u8>,
    no_key: Option<bool>,
}

impl From<PartialEncodeOptions> for Options {
    fn from(options: PartialEncodeOptions) -> Self {
        let defaults = Self::wolf();
        Self {
            press: options.press.unwrap_or(defaults.press),
            max_press: options.max_press.unwrap_or(defaults.max_press),
            always_huffman: options.always_huffman.unwrap_or(defaults.always_huffman),
            huffman_encode_kb: options.huffman_encode_kb.unwrap_or(defaults.huffman_encode_kb),
            no_key: options.no_key.unwrap_or(defaults.no_key),
        }
    }
}

/// The compression knobs a build runs with.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
struct EncodeOptions {
    /// LZ-compress files when it makes them smaller.
    press: bool,
    /// Search harder for LZ matches: slower and smaller, and not what Wolf ships.
    max_press: bool,
    /// Huffman-code every file, not only the ones it helps.
    always_huffman: bool,
    /// Files at least this many KB are Huffman-coded. DXA v8 only.
    huffman_encode_kb: u8,
    /// Leave the files unencrypted.
    no_key: bool,
}

impl EncodeOptions {
    const FIELDS: [&'static str; 5] = ["press", "maxPress", "alwaysHuffman", "huffmanEncodeKb", "noKey"];
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Options::wolf().into()
    }
}

impl From<Options> for EncodeOptions {
    fn from(options: Options) -> Self {
        Self {
            press: options.press,
            max_press: options.max_press,
            always_huffman: options.always_huffman,
            huffman_encode_kb: options.huffman_encode_kb,
            no_key: options.no_key,
        }
    }
}

/// Exactly the options Wolf's own packer uses - the default for a new `Builder` - as
/// `{ press, maxPress, alwaysHuffman, huffmanEncodeKb, noKey }`.
#[wasm_bindgen(js_name = wolfOptions, unchecked_return_type = "EncodeOptions")]
pub fn wolf_options() -> Result<JsValue> {
    to_model(&EncodeOptions::default())
}

/// An archive being assembled. Consumed by `finish`; call `free()` instead to abandon one.
#[wasm_bindgen]
pub struct Builder {
    // `DxaBuilder`'s configuration methods take `self`, so it is moved out and back in around each
    // call. It is only ever `None` inside one of those calls.
    inner: Option<DxaBuilder>,
}

impl Builder {
    pub(crate) const fn from_dxa(builder: DxaBuilder) -> Self {
        Self { inner: Some(builder) }
    }

    fn update(&mut self, change: impl FnOnce(DxaBuilder) -> DxaBuilder) {
        if let Some(builder) = self.inner.take() {
            self.inner = Some(change(builder));
        }
    }

    // `inner` is `None` only while `update` holds it, and nothing else can run then.
    const fn dxa(&mut self) -> &mut DxaBuilder {
        self.inner.as_mut().expect("a builder is always set between calls")
    }

    const fn dxa_ref(&self) -> &DxaBuilder {
        self.inner.as_ref().expect("a builder is always set between calls")
    }

    fn into_dxa(self) -> DxaBuilder {
        self.inner.expect("a builder is always set between calls")
    }
}

#[wasm_bindgen]
impl Builder {
    /// An empty archive of the given generation, packing the way Wolf does.
    #[wasm_bindgen(constructor)]
    pub fn new(generation: Generation) -> Self {
        Self::from_dxa(DxaBuilder::new(generation.into()))
    }

    /// Set the archive key string. Truncated at its first NUL and at 63 bytes, as DxLib does.
    #[wasm_bindgen(js_name = setKey)]
    pub fn set_key(&mut self, key: &[u8]) {
        self.update(|inner| inner.key(key));
    }

    /// Set Wolf's crypt version, which goes in the high half of the header flags. 0 packs without
    /// Wolf's whole-archive cipher.
    #[wasm_bindgen(js_name = setCryptVersion)]
    pub fn set_crypt_version(&mut self, version: u16) {
        self.update(|inner| inner.crypt_version(version));
    }

    /// Set the compression options: an object with any of `press`, `maxPress`, `alwaysHuffman`,
    /// `huffmanEncodeKb` and `noKey`. What it leaves out is Wolf's own setting, not what was set
    /// before.
    #[wasm_bindgen(js_name = setOptions)]
    pub fn set_options(
        &mut self,
        #[wasm_bindgen(unchecked_param_type = "Partial<EncodeOptions>")] options: JsValue,
    ) -> Result<()> {
        let options: PartialEncodeOptions = options_or_default(Some(options), &EncodeOptions::FIELDS)?;
        self.update(|inner| inner.options(options.into()));
        Ok(())
    }

    /// The options currently in force, as `wolfOptions` returns them.
    #[wasm_bindgen(js_name = getOptions, unchecked_return_type = "EncodeOptions")]
    pub fn get_options(&self) -> Result<JsValue> {
        to_model(&EncodeOptions::from(self.dxa_ref().encode_options()))
    }

    /// Put `data` at `path`, creating directories along the way. `path` is `/`- or
    /// `\`-separated raw bytes in the archive's code page. An existing file there is replaced in
    /// place.
    ///
    /// # Errors
    ///
    /// `InvalidArgument` for a path that is empty or too deep, runs through a file, or names a
    /// directory.
    pub fn insert(&mut self, path: &[u8], data: Vec<u8>) -> Result<()> {
        Ok(self.dxa().insert(path, data)?)
    }

    /// Replace the contents of an existing file, keeping everything else about it. Returns false
    /// when the path is not in the archive.
    pub fn replace(&mut self, path: &[u8], data: Vec<u8>) -> bool {
        self.dxa().replace(path, data)
    }

    /// Set the Win32 attributes and the three `FILETIME`s (creation, access, write - a
    /// `BigUint64Array` of three) of a file or directory already in the archive.
    #[wasm_bindgen(js_name = setEntryMeta)]
    pub fn set_entry_meta(&mut self, path: &[u8], attributes: f64, times: &[u64]) -> Result<()> {
        let attributes = integer(attributes, "attributes")?;
        let times: [u64; 3] = times
            .try_into()
            .map_err(|_| Failure::invalid("times must hold exactly three FILETIMEs"))?;

        match self.dxa().node_mut(path) {
            Some(node) => node.set_meta(attributes, times),
            None => return Err(Failure::out_of_range("no such file or directory in the archive")),
        }
        Ok(())
    }

    /// Lay the whole archive out and return its bytes. **Consumes the builder.**
    pub fn finish(self) -> Result<Vec<u8>> {
        Ok(self.into_dxa().finish()?)
    }
}
