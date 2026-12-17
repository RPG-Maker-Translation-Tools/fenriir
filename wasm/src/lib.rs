#![doc = include_str!("../README.md")]
#![allow(
    clippy::float_cmp,
    clippy::cast_precision_loss,
    clippy::missing_const_for_fn,
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    clippy::needless_pass_by_value
)]

mod archive;
mod builder;
mod data;
mod error;
mod game;
mod js;
pub use js::{DumpOptionsParam, ExtraKeysParam};
mod pro;
mod wolfx;

use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** What a failed call throws. `code` says which of the Rust crate's failures it was. */
export interface FenriirError extends Error {
    name: "FenriirError";
    code: ErrorCode;
}
export type ErrorCode =
    | "OutOfRange" | "InvalidArgument" | "Model"
    | "DxaTruncated" | "DxaCorrupt" | "DxaBadMagic" | "DxaUnsupportedVersion" | "DxaUndecryptable"
    | "WolfBadMagic" | "WolfTruncated" | "WolfMalformed" | "WolfDecrypt" | "WolfTrailingBytes"
    | "WolfxNotWolfx" | "WolfxTooShort" | "WolfxChecksumMismatch" | "WolfxNoKey"
    | "ProCarrierTooSmall" | "ProKeyRecoveryFailed" | "ProNotProtected" | "ProNotRecoverable";

/** Everything an archive's file table records about one file. */
export interface EntryInfo {
    path: Uint8Array;
    pathLossy: string;
    size: number;
    attributes: number;
    /** Creation, last-access and last-write times, as Win32 FILETIMEs. */
    times: BigUint64Array;
    dataAddress: number;
    pressSize?: number;
    huffSize?: number;
}

/** One of the keys built into Wolf, or into a game known to use its own. */
export interface KnownKey {
    name: string;
    cryptVersion: number;
    generation: Generation;
    key: Uint8Array;
}

/** What `detect` found. */
export interface Detected {
    kind: "known" | "custom" | "needsProKey";
    cryptVersion: number;
    key?: Uint8Array;
    name?: string;
}

/** The compression knobs a build runs with. */
export interface EncodeOptions {
    press: boolean;
    maxPress: boolean;
    alwaysHuffman: boolean;
    huffmanEncodeKb: number;
    noKey: boolean;
}

/** What a dump needs to know about the file it will replace. */
export interface DumpOptions {
    /** The file's magic was consumed by decryption: take it from `Decoded.wasEncrypted`. */
    wasEncrypted?: boolean;
    /** Strip the Wolf 3.5 Pro protection layer before writing. */
    fixPro35?: boolean;
}

/** A layer decoding peeled off a data file. */
export type DecodeStep = "projectXor" | "wolf2" | "wolf33" | "wolf35" | "lz4";

/** A text value in the data model: a string when it is valid UTF-8, byte values when it is not. */
export type Text = string | number[];

/** Everything the library's command helpers know about one command. */
export interface CommandInfo {
    event: number;
    page?: number;
    command: number;
    kind: string;
    code: number;
    indent: number;
    displayedText: Text[];
    setString?: { id: number; value: Text };
    setVariable?: { id: number; value: number };
    pictureKind?: string;
    proFeature?: string;
    wolfxKey?: { folder: Text; key: Text };
}

export type ProVersion = "v1" | "v2" | "cc2" | "v35";

/** A Wolf Pro archive key, recovered from a carrier file. */
export interface ProArchiveKey {
    version: ProVersion;
    cryptVersion: number;
    key: Uint8Array;
    proKey?: Uint8Array;
}

/** A Wolf Pro protection key, recovered from `Game.dat`. */
export interface ProtectionKey {
    version: ProVersion;
    key: Uint8Array;
}

/** A Pro v1 data file with its protection removed. */
export interface Unprotected {
    data: Uint8Array;
    projectSeed: number;
}

export interface DictionaryCounts {
    keys: number;
    stringVariables: number;
    stringValues: number;
    intVariables: number;
    intValues: number;
}

export interface DictionaryObject {
    keys: Text[];
    stringValues: Record<string, Text[]>;
    intValues: Record<string, number[]>;
}
"#;

pub use archive::{Archive, Generation, detect_archive, detect_crypt_version, key_for, known_keys};
pub use builder::{Builder, wolf_options};
pub use data::{
    Decoded, FileType, command_kind_name, decode, dump, dump_database_dat, dump_database_project, dump_save, magic,
    parse, parse_database, parse_save, project_key, save_payload,
};
pub use game::{DataFiles, classify_name, is_carrier, project_name};
pub use pro::*;
pub use wolfx::*;

/// The version of the library these bindings were built from.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::{DataFiles, FileType, classify_name, is_carrier, project_name};

    #[test]
    fn classifies_game_files_and_pairs_projects() {
        assert!(matches!(classify_name("MapData/000.mps"), Some(FileType::Map)));
        assert!(matches!(
            classify_name("BasicData/DataBase.dat"),
            Some(FileType::DataBase)
        ));
        assert_eq!(project_name("BasicData/DataBase.dat"), "BasicData/DataBase.project");
        assert!(classify_name("notes.txt").is_none());
        assert!(classify_name("BasicData/SysDataBaseBasic.project").is_none());
    }

    #[test]
    fn windows_separators_work_in_is_carrier_and_datafiles() {
        assert!(is_carrier(r"C:\game\Data\Game.wolf"));
        assert!(!is_carrier(r"C:\game\Data\Data.wolf"));

        let mut files = DataFiles::new();
        assert!(files.add(r"MapData\Map001.mps", vec![1, 2, 3]));
        assert_eq!(files.count(), 1);
    }
}
