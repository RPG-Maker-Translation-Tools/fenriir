//! The `.wolfx` cracker, as far as it can be checked without a `.wolfx` file. No Wolf Pro game with
//! `.wolfx` files is in this repository, there is no reference to compare the cipher against, and
//! building a file by running the cipher backwards would only test this crate against itself. So
//! what is pinned here is what has an independent definition, and the failure modes; the cipher
//! itself is shown right by a real Pro game's files opening.

use fenriir::{
    error::WolfxError,
    rpg::{
        bytes::Bytes,
        command::{Command, CommandKind},
    },
    wolfx,
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn the_hash_is_fnv_1a() {
    // The published 32-bit FNV-1a test vectors. (UberWolf calls it fnv1; the algorithm is the
    // xor-then-multiply one.)
    assert_eq!(wolfx::fnv1(b""), 0x811C_9DC5);
    assert_eq!(wolfx::fnv1(b"a"), 0xE40C_292C);
    assert_eq!(wolfx::fnv1(b"foobar"), 0xBF9C_F968);
}

#[test]
fn rejects_a_file_that_is_not_wolfx() {
    assert_eq!(
        wolfx::decrypt(b"nope", b"key", b"", 0).unwrap_err(),
        WolfxError::NotWolfx
    );
    assert_eq!(
        wolfx::crack(b"not a wolfx file at all", &wolfx::Dictionary::new(), None).unwrap_err(),
        WolfxError::NotWolfx
    );
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn a_dictionary_without_the_answer_finds_no_key() {
    // Something that opens like a `.wolfx` file and is not one any key opens.
    let mut file = wolfx::MAGIC.to_vec();
    file.extend((0..2000u32).map(|i| (i * 31 + 7) as u8));

    let mut dict = wolfx::Dictionary::new();
    dict.keys.insert(b"decoy".to_vec());
    assert_eq!(wolfx::crack(&file, &dict, None).unwrap_err(), WolfxError::NoKey);
}

#[test]
fn a_new_dictionary_always_tries_the_empty_key_and_a_default_one_does_not() {
    assert!(wolfx::Dictionary::new().keys.contains(&Vec::new()));
    assert!(wolfx::Dictionary::default().keys.is_empty());
}

#[test]
fn harvest_collects_every_string_number_and_key_the_scripts_assign() {
    let command = |kind, args: &[u32], strings: &[&'static [u8]]| Command {
        kind,
        args: args.to_vec(),
        string_args: strings.iter().map(|text| Bytes::borrowed(text)).collect(),
        indent: 0,
        move_route: None,
        terminator: 0,
        v35_unknown: Bytes::default(),
    };
    let commands = [
        command(CommandKind::SetString, &[5], &[b"magic"]),
        // The 3,000,000 and 2,000,000 ranges address the same variables.
        command(CommandKind::SetString, &[3_000_005], &[b"other"]),
        command(CommandKind::SetVariable, &[2_000_007, 42], &[]),
        command(CommandKind::SetVariable, &[7, 43], &[]),
        command(CommandKind::ProFeature, &[7], &[b"Picture", b"secret"]),
        // Neither a key-setting feature nor a command that assigns anything.
        command(CommandKind::ProFeature, &[8], &[b"Picture", b"not a key"]),
        command(CommandKind::Message, &[5], &[b"not a value"]),
    ];

    let mut dictionary = wolfx::Dictionary::new();
    dictionary.harvest(&commands);

    let strings = BTreeSet::from([b"magic".to_vec(), b"other".to_vec()]);
    assert_eq!(dictionary.string_values, BTreeMap::from([(5, strings)]));
    assert_eq!(dictionary.int_values, BTreeMap::from([(7, BTreeSet::from([42, 43]))]));
    assert_eq!(dictionary.keys, BTreeSet::from([Vec::new(), b"secret".to_vec()]));
}

// Static pre-encrypted .wolfx vectors (independent of wolfx encryption helpers at test runtime):
// payload = (0..64).map(|i| (i * 17 + 3) as u8), key = b"my_wolfx_key".
// Vector 1: string_index = 5, magic_str = b"magic_word", int_index = 7, magic_int = 4242.
#[rustfmt::skip]
const WOLFX_WITH_VARS: &[u8] = &[
    87, 79, 76, 70, 88, 18, 52, 86, 120, 154, 118, 88, 246, 229, 20, 245, 134, 101, 220, 188,
    146, 218, 192, 143, 175, 63, 100, 202, 37, 96, 229, 95, 68, 6, 152, 37, 95, 227, 229, 21, 22,
    17, 35, 91, 228, 76, 136, 33, 38, 28, 70, 236, 56, 245, 163, 217, 220, 40, 193, 38, 93, 5,
    72, 176, 224, 23, 107, 117, 253, 143, 90, 119, 187, 57, 128, 138, 16, 27, 106, 10, 94, 62, 44,
    195, 91, 163, 16, 206, 121, 196, 185, 3, 240, 42, 44, 161, 19, 199, 201, 89, 2, 173, 55, 95,
    216, 232, 116, 157, 178, 48, 210, 104, 244, 209, 143, 21, 232, 180, 245, 34, 129, 225, 20, 108,
    20, 251, 159, 241, 177, 235, 182, 187, 175, 69, 148, 142, 108, 255, 214, 246, 202, 210, 184, 71,
    23, 199, 124, 2, 13, 88, 77, 7, 44, 142, 240, 125, 167, 235, 125, 221, 206, 137, 27, 147, 204,
    84, 96, 153, 142, 148, 174, 212, 96, 253, 27, 145, 164, 144, 217, 110, 181, 125, 32, 104, 72,
    159, 67, 173, 197, 135, 194, 63, 99, 161, 248, 194, 120, 3, 194, 242, 54, 182, 4, 59, 131, 171,
    232, 134, 193, 188, 161, 75, 216, 18, 132, 121, 251, 79, 33, 129, 122, 165, 175, 23, 128, 112,
    76, 213, 154, 40, 186, 208, 92, 89, 231, 45, 48, 188, 77, 234, 121, 89, 12, 164, 124, 3, 119,
    169, 25, 99, 158, 227, 151, 77, 12, 70, 52, 103, 46, 62, 34, 202, 16, 63, 255, 79, 78, 115, 71,
    93, 60, 246, 132, 119, 254, 142, 146, 218, 192, 143, 175, 63, 100, 202, 37, 96, 229, 95, 68, 6,
    152, 37, 95, 227, 229, 21, 22, 17, 35, 91, 228, 76, 136, 33, 38, 28, 70, 236, 56, 245, 163,
    217, 220, 40, 193, 38, 93, 5, 72, 176, 224, 23, 107, 117, 253, 143, 90, 119, 187, 57, 128, 138,
    16, 27, 106, 10, 94, 62, 44, 195, 91, 163, 16, 206, 121, 196, 185, 3, 240, 42, 44, 161, 19,
    199, 201, 89, 2, 173, 55, 95, 216, 232, 116, 157, 178, 48, 210, 104, 244, 209, 143, 21, 232,
    180, 245, 34, 129, 225, 20, 108, 20, 251, 159, 241, 177, 235, 182, 187, 175, 69, 148, 142, 108,
    255, 214, 246, 202, 210, 184, 71, 23, 199, 124, 2, 13, 88, 77, 7, 44, 142, 240, 125, 167, 235,
    125, 221, 206, 137, 27, 147, 204, 84, 96, 153, 142, 148, 174, 212, 96, 253, 27, 145, 164, 144,
    217, 110, 181, 125, 32, 104, 72, 159, 67, 173, 197, 135, 194, 63, 99, 161, 248, 194, 120, 3,
    194, 242, 54, 182, 4, 59, 131, 171, 232, 134, 193, 188, 161, 75, 216, 18, 132, 121, 251, 79,
    33, 129, 122, 165, 175, 23, 128, 112, 76, 213, 154, 40, 186, 208, 92, 89, 231, 45, 48, 188, 77,
    234, 121, 89, 12, 164, 124, 3, 119, 169, 25, 99, 158, 227, 151, 77, 12, 70, 52, 103, 46, 62,
    34, 202, 16, 63, 255, 79, 78, 115, 71, 93, 60, 246, 132, 119, 254, 142, 146, 218, 192, 143,
    175, 63, 100, 202, 37, 96, 229, 95, 68, 6, 152, 37, 95, 227, 229, 21, 22, 17, 35, 91, 228, 76,
    136, 33, 38, 28, 70, 236, 56, 245, 163, 217, 220, 40, 193, 38, 93, 5, 72, 176, 224, 23, 107,
    117, 253, 143, 90, 119, 187, 57, 128, 138, 16, 27, 106, 10, 94, 62, 44, 195, 91, 163, 16, 206,
    121, 196, 185, 3, 240, 42, 44, 161, 19, 199, 201, 89, 2, 173, 55, 95, 216, 232, 116, 157, 178,
    48, 209, 124, 209, 231, 200, 77, 129, 206, 126, 190, 44, 95, 219, 140, 229, 249, 140, 213, 132,
    173, 225, 211, 214, 207, 15, 34, 209, 49, 9, 6, 203, 192, 155, 115, 82, 145, 27, 122, 132, 194,
    230, 187, 225, 80, 31, 125, 182, 201, 78, 153, 155, 239, 108, 27, 85, 254, 219, 85, 83, 122, 81,
    196, 65, 207,
];

// Vector 2: string_index = 10_000, magic_str = b"", int_index = 1_000_000, magic_int = 0.
#[rustfmt::skip]
const WOLFX_NO_VARS: &[u8] = &[
    87, 79, 76, 70, 88, 18, 52, 86, 120, 154, 81, 77, 150, 84, 143, 178, 230, 251, 155, 136,
    165, 79, 218, 251, 147, 220, 35, 189, 64, 245, 189, 110, 121, 155, 134, 103, 119, 48, 167, 105,
    108, 129, 113, 98, 221, 231, 130, 83, 11, 196, 27, 149, 72, 109, 245, 214, 241, 179, 206, 95,
    111, 216, 31, 193, 148, 185, 41, 74, 213, 31, 74, 11, 131, 236, 211, 205, 112, 133, 45, 62,
    105, 171, 54, 183, 103, 64, 87, 185, 28, 81, 225, 50, 205, 183, 50, 227, 59, 20, 139, 37,
    120, 61, 101, 102, 225, 67, 126, 239, 159, 232, 143, 17, 132, 73, 217, 26, 197, 47, 250, 91,
    179, 60, 67, 29, 96, 85, 221, 206, 153, 123, 166, 199, 151, 144, 199, 201, 12, 97, 145, 194,
    253, 71, 162, 51, 43, 36, 59, 117, 104, 205, 21, 54, 17, 19, 238, 63, 143, 56, 63, 161,
    180, 25, 73, 170, 245, 255, 106, 235, 163, 76, 243, 173, 16, 101, 77, 158, 137, 11, 214, 23,
    135, 160, 119, 25, 60, 49, 1, 146, 237, 23, 210, 67, 91, 116, 171, 133, 24, 157, 133, 198,
    1, 35, 30, 79, 191, 72, 175, 241, 164, 41, 249, 122, 229, 143, 154, 59, 211, 156, 99, 253,
    0, 53, 253, 46, 185, 219, 70, 167, 183, 240, 231, 169, 44, 193, 177, 34, 29, 39, 66, 147,
    75, 132, 91, 213, 8, 173, 53, 150, 49, 243, 142, 159, 175, 152, 95, 1, 84, 249, 105, 10,
    21, 95, 10, 75, 195, 172, 94, 15, 127, 136, 111, 177, 228, 233, 185, 186, 165, 79, 218, 251,
    147, 220, 35, 189, 64, 245, 189, 110, 121, 155, 134, 103, 119, 48, 167, 105, 108, 129, 113, 98,
    221, 231, 130, 83, 11, 196, 27, 149, 72, 109, 245, 214, 241, 179, 206, 95, 111, 216, 31, 193,
    148, 185, 41, 74, 213, 31, 74, 11, 131, 236, 211, 205, 112, 133, 45, 62, 105, 171, 54, 183,
    103, 64, 87, 185, 28, 81, 225, 50, 205, 183, 50, 227, 59, 20, 139, 37, 120, 61, 101, 102,
    225, 67, 126, 239, 159, 232, 143, 17, 132, 73, 217, 26, 197, 47, 250, 91, 179, 60, 67, 29,
    96, 85, 221, 206, 153, 123, 166, 199, 151, 144, 199, 201, 12, 97, 145, 194, 253, 71, 162, 51,
    43, 36, 59, 117, 104, 205, 21, 54, 17, 19, 238, 63, 143, 56, 63, 161, 180, 25, 73, 170,
    245, 255, 106, 235, 163, 76, 243, 173, 16, 101, 77, 158, 137, 11, 214, 23, 135, 160, 119, 25,
    60, 49, 1, 146, 237, 23, 210, 67, 91, 116, 171, 133, 24, 157, 133, 198, 1, 35, 30, 79,
    191, 72, 175, 241, 164, 41, 249, 122, 229, 143, 154, 59, 211, 156, 99, 253, 0, 53, 253, 46,
    185, 219, 70, 167, 183, 240, 231, 169, 44, 193, 177, 34, 29, 39, 66, 147, 75, 132, 91, 213,
    8, 173, 53, 150, 49, 243, 142, 159, 175, 152, 95, 1, 84, 249, 105, 10, 21, 95, 10, 75,
    195, 172, 94, 15, 127, 136, 111, 177, 228, 233, 185, 186, 165, 79, 218, 251, 147, 220, 35, 189,
    64, 245, 189, 110, 121, 155, 134, 103, 119, 48, 167, 105, 108, 129, 113, 98, 221, 231, 130, 83,
    11, 196, 27, 149, 72, 109, 245, 214, 241, 179, 206, 95, 111, 216, 31, 193, 148, 185, 41, 74,
    213, 31, 74, 11, 131, 236, 211, 205, 112, 133, 45, 62, 105, 171, 54, 183, 103, 64, 87, 185,
    28, 81, 225, 50, 205, 183, 50, 227, 59, 20, 139, 37, 120, 61, 101, 102, 225, 67, 126, 239,
    159, 232, 140, 5, 161, 127, 158, 66, 172, 85, 113, 199, 30, 130, 140, 253, 145, 87, 206, 234,
    172, 61, 241, 175, 238, 26, 92, 101, 177, 175, 78, 50, 252, 85, 129, 7, 110, 114, 92, 13,
    225, 87, 190, 138, 220, 205, 1, 63, 158, 26, 12, 229, 225, 127, 62, 34, 108, 85, 209, 39,
    126, 162, 12, 189, 49, 87,
];

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn decrypt_and_crack_synthetic_wolfx_roundtrip_and_errors() {
    let payload: Vec<u8> = (0..64u32).map(|i| (i * 17 + 3) as u8).collect();
    let key = b"my_wolfx_key";
    let magic_str = b"magic_word";
    let magic_int = 4242u32;

    // 1) int_index < MAX_INT_INDEX and string_index < MAX_STRING_INDEX
    let enc = WOLFX_WITH_VARS;

    let dec = wolfx::decrypt(enc, key, magic_str, magic_int).unwrap();
    assert_eq!(dec.payload(), payload.as_slice());
    assert_eq!(dec.key, key);
    assert_eq!(dec.magic_str, magic_str);
    assert_eq!(dec.magic_int, magic_int);

    // Wrong parameters -> ChecksumMismatch
    assert_eq!(
        wolfx::decrypt(enc, key, b"wrong_str", magic_int).unwrap_err(),
        WolfxError::ChecksumMismatch
    );
    // Truncated before data_offset -> TooShort
    assert_eq!(
        wolfx::decrypt(&enc[..dec.data_offset], key, magic_str, magic_int).unwrap_err(),
        WolfxError::TooShort
    );

    // Crack with dictionary
    let mut dict = wolfx::Dictionary::default();
    dict.keys.insert(b"decoy_key".to_vec());
    dict.keys.insert(key.to_vec());
    dict.string_values
        .insert(5, BTreeSet::from([b"wrong".to_vec(), magic_str.to_vec()]));
    dict.int_values.insert(7, BTreeSet::from([99, magic_int]));

    let cracked = wolfx::crack(enc, &dict, None).unwrap();
    assert_eq!(cracked.payload(), payload.as_slice());

    // Crack using hint even when dictionary has no matching entries
    let empty_dict = wolfx::Dictionary::default();
    let hinted = wolfx::crack(enc, &empty_dict, Some(&cracked)).unwrap();
    assert_eq!(hinted.payload(), payload.as_slice());

    // Missing int candidate -> NoKey
    let mut no_int_dict = dict.clone();
    no_int_dict.int_values.clear();
    assert_eq!(wolfx::crack(enc, &no_int_dict, None).unwrap_err(), WolfxError::NoKey);

    // Missing string candidate -> NoKey
    let mut no_str_dict = dict.clone();
    no_str_dict.string_values.clear();
    assert_eq!(wolfx::crack(enc, &no_str_dict, None).unwrap_err(), WolfxError::NoKey);

    // 2) int_index >= MAX_INT_INDEX and string_index >= MAX_STRING_INDEX (empty magic_str, magic_int = 0)
    let enc_no_vars = WOLFX_NO_VARS;
    let dec_no_vars = wolfx::decrypt(enc_no_vars, key, b"", 999).unwrap();
    assert_eq!(dec_no_vars.payload(), payload.as_slice());

    let cracked_no_vars = wolfx::crack(enc_no_vars, &no_int_dict, None).unwrap();
    assert_eq!(cracked_no_vars.payload(), payload.as_slice());
}
