//! Error codes are dense and every one has a name. (The C header that declares them is generated
//! from the Rust enum, so there is nothing left to keep in sync with it.)

#![allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
#![allow(
    clippy::maybe_infinite_iter,
    reason = "The error name function returns unknown after the finite error-code range."
)]
use fenriir::{FenriirError, fenriir_error_name};
use std::ffi::CStr;

fn name(code: i32) -> String {
    unsafe { CStr::from_ptr(fenriir_error_name(code)) }
        .to_str()
        .unwrap()
        .to_owned()
}

#[test]
fn every_error_code_has_a_name() {
    // `FenriirError`'s own name table is an exhaustive `match`, so a variant without a name does not
    // compile; what is left to check is that the codes run without gaps from `Ok`.
    let named = (0..).take_while(|&code| name(code) != "unknown").count();

    assert!(named > FenriirError::Collision as usize, "only {named} codes are named");
    for code in named as i32..1000 {
        assert_eq!(
            name(code),
            "unknown",
            "code {code} is named after the first unnamed one"
        );
    }
}

#[test]
fn an_unknown_error_code_is_named_unknown() {
    for code in [-1, 1000, i32::MAX] {
        assert_eq!(name(code), "unknown");
    }
}
