//! Small conversions between Rust values and the JavaScript ones the API hands out.
//!
//! ```js
//! const entry = archive.entries()[0];
//! console.log(entry.pathLossy);
//! ```

use crate::error::{Failure, Result};
use js_sys::{Array, Object, Reflect, Uint8Array};
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::*;

/// A plain object with these fields, in this order.
pub fn object<const N: usize>(fields: [(&str, JsValue); N]) -> JsValue {
    let object = Object::new();
    for (name, value) in fields {
        // Setting a property on an object that was just created cannot throw.
        Reflect::set(&object, &JsValue::from_str(name), &value).ok();
    }
    object.into()
}

/// A `Uint8Array` holding a copy of `bytes`.
pub fn bytes(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

/// A number, for a size or an offset. Exact up to 2^53, and nothing a wasm32 address space can hold
/// comes near that.
pub fn number(value: u64) -> JsValue {
    JsValue::from_f64(value as f64)
}

/// A number that is not there when the value is not.
pub fn maybe_number(value: Option<u64>) -> JsValue {
    value.map_or(JsValue::UNDEFINED, number)
}

/// An integer argument that arrived as a JavaScript number: finite, whole, and no larger than a
/// number can hold exactly.
pub fn integer(value: f64, what: &str) -> Result<u64> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= 9_007_199_254_740_991.0 {
        Ok(value as u64)
    } else {
        Err(Failure::invalid(&format!("{what} must be a non-negative integer")))
    }
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "DumpOptions")]
    pub type DumpOptionsParam;

    #[wasm_bindgen(typescript_type = "Uint8Array[]")]
    pub type ExtraKeysParam;
}

/// A list of `Uint8Array`s - candidate keys - as owned byte vectors. Absent means none.
pub fn byte_arrays(list: Option<ExtraKeysParam>) -> Result<Vec<Vec<u8>>> {
    let Some(list) = list.map(JsValue::from) else {
        return Ok(Vec::new());
    };
    if list.is_null() || list.is_undefined() {
        return Ok(Vec::new());
    }
    let list = list
        .dyn_into::<Array>()
        .map_err(|_| Failure::invalid("extraKeys must be an array of Uint8Array"))?;

    list.iter()
        .map(|item| {
            item.dyn_into::<Uint8Array>()
                .map(|array| array.to_vec())
                .map_err(|_| Failure::invalid("a key must be a Uint8Array"))
        })
        .collect()
}

/// A model value as a JavaScript object.
pub fn to_model<T: Serialize + ?Sized>(value: &T) -> Result<JsValue> {
    Ok(serde_wasm_bindgen::to_value(value)?)
}

/// A JavaScript object back as a model value.
pub fn from_model<T: DeserializeOwned>(value: JsValue) -> Result<T> {
    Ok(serde_wasm_bindgen::from_value(value)?)
}

/// An options object, or its defaults when there is none.
///
/// `serde_wasm_bindgen` reads only the fields a struct knows and skips every other property, which
/// would turn a misspelt option into one that quietly does nothing - and for an option such as
/// `wasEncrypted` that is a corrupt file. So the keys are checked against `known` first.
pub fn options_or_default<T: DeserializeOwned + Default>(value: Option<JsValue>, known: &[&str]) -> Result<T> {
    let Some(value) = value.filter(|value| !value.is_undefined() && !value.is_null()) else {
        return Ok(T::default());
    };

    if let Some(object) = value.dyn_ref::<Object>() {
        for key in Object::keys(object) {
            let key = key.as_string().unwrap_or_default();
            if !known.contains(&key.as_str()) {
                return Err(Failure::new(
                    "Model",
                    format!("unknown option `{key}`; the options are {}", known.join(", ")),
                ));
            }
        }
    }
    from_model(value)
}
