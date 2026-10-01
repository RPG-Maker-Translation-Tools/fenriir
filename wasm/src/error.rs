//! What a failed call throws.
//!
//! An `Error` named `FenriirError`. Its `message` is the Rust error's own text, and its `code`
//! says which failure it was - one code for every way the Rust crate can fail, spelled like the C
//! API's error codes - so a caller can branch on it without parsing the message.

use fenriir::error::{DxaError, ProError, WolfError, WolfxError};
use js_sys::{Error, Reflect};
use wasm_bindgen::prelude::*;

/// A failure, ready to be thrown: the `code` property and the message.
#[derive(Debug)]
pub struct Failure {
    code: &'static str,
    message: String,
}

pub type Result<T> = core::result::Result<T, Failure>;

impl Failure {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// The same failure, saying which file it happened in.
    pub fn in_file(mut self, name: &str) -> Self {
        self.message = format!("{name}: {}", self.message);
        self
    }

    /// An index or a request the data cannot satisfy.
    pub fn out_of_range(what: &str) -> Self {
        Self::new("OutOfRange", what)
    }

    /// An argument that is not valid: a wrong length, a number that is not an integer.
    pub fn invalid(what: &str) -> Self {
        Self::new("InvalidArgument", what)
    }
}

impl From<Failure> for JsValue {
    #[allow(
        clippy::use_self,
        reason = "Keep the existing explicit API and format-oriented organization."
    )]
    fn from(failure: Failure) -> Self {
        let error = Error::new(&failure.message);
        error.set_name("FenriirError");
        let target: &JsValue = error.as_ref();
        // Setting a property on an `Error` that was just created cannot throw.
        Reflect::set(target, &JsValue::from_str("code"), &JsValue::from_str(failure.code)).ok();
        error.into()
    }
}

/// A JavaScript object that did not have the shape the data model asked for.
impl From<serde_wasm_bindgen::Error> for Failure {
    fn from(error: serde_wasm_bindgen::Error) -> Self {
        Self::new("Model", error.to_string())
    }
}

impl From<DxaError> for Failure {
    fn from(error: DxaError) -> Self {
        let code = match error {
            DxaError::Truncated { .. } => "DxaTruncated",
            DxaError::Corrupt { .. } => "DxaCorrupt",
            DxaError::Invalid { .. } => "InvalidArgument",
            DxaError::BadMagic => "DxaBadMagic",
            DxaError::UnsupportedVersion { .. } => "DxaUnsupportedVersion",
            DxaError::Undecryptable { .. } => "DxaUndecryptable",
        };
        Self::new(code, error.to_string())
    }
}

impl From<WolfError> for Failure {
    fn from(error: WolfError) -> Self {
        let code = match error {
            WolfError::BadMagic => "WolfBadMagic",
            WolfError::Truncated { .. } => "WolfTruncated",
            WolfError::Decrypt { .. } => "WolfDecrypt",
            WolfError::TrailingBytes { .. } => "WolfTrailingBytes",
            WolfError::Malformed { .. } => "WolfMalformed",
            WolfError::Invalid { .. } => "InvalidArgument",
        };
        Self::new(code, error.to_string())
    }
}

impl From<WolfxError> for Failure {
    fn from(error: WolfxError) -> Self {
        let code = match error {
            WolfxError::NotWolfx => "WolfxNotWolfx",
            WolfxError::TooShort => "WolfxTooShort",
            WolfxError::ChecksumMismatch => "WolfxChecksumMismatch",
            WolfxError::NoKey => "WolfxNoKey",
        };
        Self::new(code, error.to_string())
    }
}

impl From<ProError> for Failure {
    fn from(error: ProError) -> Self {
        let code = match error {
            ProError::CarrierTooSmall => "ProCarrierTooSmall",
            ProError::KeyRecoveryFailed => "ProKeyRecoveryFailed",
            ProError::NotProtected => "ProNotProtected",
            ProError::NotRecoverable => "ProNotRecoverable",
        };
        Self::new(code, error.to_string())
    }
}
