//! Expose Wolf archives, game data and saves to Python.
//!
//! ```python
//! from fenriir import Game
//! print(Game.open("Game").archives)
//! ```

use fenriir::{crypt, dxa, game, pro, rng, rpg, wolfx};
use pyo3::{
    IntoPyObjectExt,
    exceptions::{PyIndexError, PyRuntimeError, PyTypeError, PyValueError},
    prelude::*,
    types::{PyBytes, PyList},
};

type Object = Py<PyAny>;
type Arg<'py> = Bound<'py, PyAny>;

fn invalid(message: &str) -> PyErr {
    PyValueError::new_err(message.to_owned())
}

fn fixed<const N: usize>(data: &[u8]) -> PyResult<&[u8; N]> {
    data.try_into()
        .map_err(|_| PyValueError::new_err(format!("expected {N} bytes")))
}

fn bytes(py: Python<'_>, data: &[u8]) -> Object {
    PyBytes::new(py, data).into_any().unbind()
}

trait ResultExt<T> {
    fn checked(self) -> PyResult<T>;
}

macro_rules! errors {
    ($($ty:path => $name:ident { $($variant:ident $( { $($field:ident),* } )? ),* };)*) => {$(
        impl<T> ResultExt<T> for Result<T,$ty> {
            fn checked(self) -> PyResult<T> {
                self.map_err(|err| {
                    use $ty as Error;
                    Python::attach(|py| -> PyResult<PyErr> {
                        let class = py.import("fenriir.error")?.getattr(stringify!($name))?;
                        let exception = class.call1((err.to_string(),))?;
                        match err {
                            $(Error::$variant $( { $($field),* } )? => {
                                exception.setattr("kind",stringify!($variant))?;
                                $($(exception.setattr(stringify!($field),$field)?;)*)?
                            }),*
                        }
                        Ok(PyErr::from_value(exception))
                    }).unwrap_or_else(|error| error)
                })
            }
        }
    )*};
}
errors! {
 fenriir::error::WolfError => WolfError { Truncated{what}, Malformed{what,offset}, BadMagic, Decrypt{what}, TrailingBytes{remaining}, Invalid{what} };
 fenriir::error::DxaError => DxaError { Truncated{what}, Corrupt{what}, BadMagic, UnsupportedVersion{version}, Invalid{what}, Undecryptable{what} };
 fenriir::error::ProError => ProError { CarrierTooSmall, KeyRecoveryFailed, NotProtected, NotRecoverable };
 fenriir::error::WolfxError => WolfxError { NotWolfx, TooShort, ChecksumMismatch, NoKey };
}

#[macro_use]
mod models;
use models::Model;
mod archive;
mod coder;
mod constants;
mod data;
mod extra;
mod game_api;
mod primitives;
macro_rules! register {
    ($module:ident, $group:ident, $($fun:ident),+) => {
        $($module.add_function(wrap_pyfunction!($group::$fun, $module)?)?;)+
    }
}
#[allow(clippy::too_many_lines)]
#[pymodule(name = "_native")]
fn native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add(
        "CRYPT_DATADECRYPT_V3_5_AES_DATA_OFFSET",
        crypt::datadecrypt::v3_5::AES_DATA_OFFSET,
    )?;
    m.add(
        "CRYPT_DXARCKEY_V2_AES_DATA_OFFSET",
        crypt::dxarckey::v2::AES_DATA_OFFSET,
    )?;
    m.add(
        "CRYPT_DATADECRYPT_V3_3_AES_DATA_OFFSET",
        crypt::datadecrypt::v3_3::AES_DATA_OFFSET,
    )?;
    m.add("DXA_DETECT_ARCHIVE_EXTENSIONS", dxa::detect::ARCHIVE_EXTENSIONS)?;
    m.add("DXA_HEADER_ATTRIBUTE_DIRECTORY", dxa::header::ATTRIBUTE_DIRECTORY)?;
    m.add("GAME_BASIC_DATA_FOLDER", game::BASIC_DATA_FOLDER)?;
    m.add("PRO_CARRIER_NAMES", pro::CARRIER_NAMES)?;
    m.add("DXA_DETECT_CC2_PRO_VERSION", dxa::detect::CC2_PRO_VERSION)?;
    m.add("RPG_SAVE_CRYPT_HEADER_SIZE", rpg::save::CRYPT_HEADER_SIZE)?;
    m.add(
        "CRYPT_DATADECRYPT_CRYPT_HEADER_SIZE",
        crypt::datadecrypt::CRYPT_HEADER_SIZE,
    )?;
    m.add("GAME_DATA_FOLDER", game::DATA_FOLDER)?;
    m.add("WOLFX_DECRYPT_BLOB_SIZE", wolfx::DECRYPT_BLOB_SIZE)?;
    m.add("PRO_DEC_START", pro::DEC_START)?;
    m.add("DXA_KEY_DEFAULT_KEY_STRING", dxa::key::DEFAULT_KEY_STRING)?;
    m.add("CRYPT_DATADECRYPT_DEFAULT_SEEDS", crypt::datadecrypt::DEFAULT_SEEDS)?;
    m.add("CRYPT_SHA512_DIGEST_LEN", crypt::sha512::DIGEST_LEN)?;
    m.add("CRYPT_PROTKEY_ENCRYPTED_KEY_SIZE", crypt::protkey::ENCRYPTED_KEY_SIZE)?;
    m.add("DXA_HEADER_FLAG_NO_HEAD_PRESS", dxa::header::FLAG_NO_HEAD_PRESS)?;
    m.add("DXA_HEADER_FLAG_NO_KEY", dxa::header::FLAG_NO_KEY)?;
    m.add("CRYPT_DATADECRYPT_GAME_DAT_SEEDS", crypt::datadecrypt::GAME_DAT_SEEDS)?;
    m.add("GAME_GAME_EXE_NAMES", game::GAME_EXE_NAMES)?;
    m.add("CRYPT_DXARCKEY_V2_HEADER_SIZE", crypt::dxarckey::v2::HEADER_SIZE)?;
    m.add("RPG_SAVE_HIGHEST_VERSION", rpg::save::HIGHEST_VERSION)?;
    m.add("DXA_HEADER_HUFFMAN_WHOLE_FILE", dxa::header::HUFFMAN_WHOLE_FILE)?;
    m.add("CRYPT_AES_IV_SIZE", crypt::aes::IV_SIZE)?;
    m.add("DXA_KEY_KEY_BYTES_V5", dxa::key::KEY_BYTES_V5)?;
    m.add("DXA_KEY_KEY_BYTES_V8", dxa::key::KEY_BYTES_V8)?;
    m.add("CRYPT_AES_KEY_EXP_SIZE", crypt::aes::KEY_EXP_SIZE)?;
    m.add("CRYPT_AES_KEY_SIZE", crypt::aes::KEY_SIZE)?;
    m.add("CRYPT_KEYSTREAM_KEY_SIZE", crypt::keystream::KEY_SIZE)?;
    m.add("CRYPT_CHACHA20_KEY_SIZE", crypt::chacha20::KEY_SIZE)?;
    m.add("DXA_KEY_KEY_STRING_MAX", dxa::key::KEY_STRING_MAX)?;
    m.add("RPG_SAVE_LEAD_BYTE", rpg::save::LEAD_BYTE)?;
    m.add("WOLFX_MAGIC", wolfx::MAGIC)?;
    m.add("DXA_HEADER_MAGIC", dxa::header::MAGIC)?;
    m.add("RPG_GAME_DAT_MAGIC_STRING", rpg::game_dat::MAGIC_STRING)?;
    m.add(
        "CRYPT_DATADECRYPT_V3_3_MAX_AES_SIZE",
        crypt::datadecrypt::v3_3::MAX_AES_SIZE,
    )?;
    m.add("CRYPT_PROTKEY_MIN_KEY_LEN", crypt::protkey::MIN_KEY_LEN)?;
    m.add("RPG_SAVE_NEWER_VERSION", rpg::save::NEWER_VERSION)?;
    m.add("CRYPT_CHACHA20_NONCE_SIZE", crypt::chacha20::NONCE_SIZE)?;
    m.add("PRO_UNPROTECT_PROTECTED_FILES", pro::unprotect::PROTECTED_FILES)?;
    m.add("DXA_DETECT_PRO_CRYPT_VERSION", dxa::detect::PRO_CRYPT_VERSION)?;
    m.add(
        "CRYPT_DATADECRYPT_V3_5_PRO_SPECIAL_SIZE",
        crypt::datadecrypt::v3_5::PRO_SPECIAL_SIZE,
    )?;
    m.add("CRYPT_AES_PW_SIZE", crypt::aes::PW_SIZE)?;
    m.add("CRYPT_AES_ROUND_KEY_SIZE", crypt::aes::ROUND_KEY_SIZE)?;
    m.add("CRYPT_KEYSTREAM_SALT_SIZE", crypt::keystream::SALT_SIZE)?;
    m.add("WOLFX_STATIC_BLOB_SIZE", wolfx::STATIC_BLOB_SIZE)?;
    m.add("RPG_COMMON_EVENTS_VERSIONS_V35", rpg::common_events::VERSIONS_V35)?;
    m.add("RPG_MAP_VERSION_PACKED", rpg::map::VERSION_PACKED)?;
    m.add("RPG_MAP_VERSION_V35", rpg::map::VERSION_V35)?;
    m.add("DXA_HEADER_VERSION_V5", dxa::header::VERSION_V5)?;
    m.add("DXA_HEADER_VERSION_V6", dxa::header::VERSION_V6)?;
    m.add("DXA_HEADER_VERSION_V8", dxa::header::VERSION_V8)?;
    m.add_class::<archive::Archive>()?;
    m.add_class::<archive::Entry>()?;
    m.add_class::<archive::Builder>()?;
    register!(
        m,
        archive,
        known_keys,
        key_for,
        crypt_version,
        detect,
        write_name,
        directory_parse,
        directory_write
    );
    m.add_class::<coder::Cursor>()?;
    m.add_class::<coder::Sink>()?;
    m.add_class::<coder::Decoded>()?;
    register!(m, coder, encode);
    register!(
        m,
        constants,
        rpg_game_dat_magic,
        rpg_map_magic,
        rpg_common_events_magic,
        rpg_database_magic
    );
    register!(
        m,
        data,
        field_slot,
        row_get,
        variable_type_values,
        pro_key_split,
        options_wolf,
        name_parse,
        dictionary_harvest,
        file_kind_static_salt,
        file_kind_magic,
        file_kind_seed_indices,
        file_head_is_directory,
        file_head_parse,
        file_head_write,
        generation_head_size,
        generation_key_bytes,
        generation_is_wide,
        generation_none,
        generation_directory_size,
        generation_write_head_size,
        generation_file_head_size,
        generation_for_version,
        head_crypt_version,
        head_no_key,
        head_no_head_press,
        head_xors_at_file_offset,
        head_parse,
        head_write,
        archive_key_key_buffer,
        kind_seed_indices,
        file_type_crypt_header_size,
        file_type_seed_indices,
        file_type_pro_v3_kind,
        command_set_string_id,
        command_set_string_value,
        command_set_variable_id,
        command_set_variable_value,
        command_wolfx_key,
        command_displayed_text,
        command_set_displayed_text,
        command_validate,
        command_parse,
        command_dump,
        command_kind_label,
        command_picture_kind,
        command_pro_feature_kind,
        route_command_parse,
        route_command_dump,
        common_event_fix_pro35_description,
        common_event_parse,
        common_event_dump,
        common_events_validate,
        common_events_dump,
        common_events_parse,
        common_events_write,
        database_validate,
        database_dump_dat,
        database_dump_project,
        database_parse,
        field_is_string,
        type_fix_pro35_description,
        game_dat_validate,
        game_dat_dump,
        game_dat_fix_up,
        game_dat_parse,
        event_parse,
        event_dump,
        map_validate,
        map_dump,
        map_parse,
        map_write,
        page_parse,
        page_dump,
        raw_save_is_utf8,
        raw_save_parse,
        raw_save_dump,
        save_is_utf8,
        save_validate,
        save_dump,
        save_parse,
        save_to_raw,
        save_from_raw,
        grid_read,
        grid_validate,
        grid_write,
        part1_read,
        part1_validate,
        part1_write,
        part1_block_read,
        part1_block_validate,
        part1_block_write,
        part1_entry_read,
        part1_entry_validate,
        part1_entry_write,
        part1_run_read,
        part1_run_validate,
        part1_run_write,
        part2_read,
        part2_validate,
        part2_write,
        part3_read,
        part3_validate,
        part3_write,
        part4_read,
        part4_validate,
        part4_write,
        part5_read,
        part5_validate,
        part5_write,
        part5_item_read,
        part5_item_validate,
        part5_item_write,
        part7_read,
        part7_validate,
        part7_write,
        part7_item_read,
        part7_item_validate,
        part7_item_write,
        versioned_texts_read,
        versioned_texts_validate,
        versioned_texts_write,
        variable_database_read,
        variable_database_validate,
        variable_database_write,
        variable_type_read,
        variable_type_validate,
        variable_type_write,
        text16_read,
        text16_validate,
        text16_write,
        text32_read,
        text32_validate,
        text32_write,
        cracked_payload
    );
    register!(m, extra, to_json, from_json, crack, command_info);
    m.add_class::<game_api::Game>()?;
    m.add_class::<game_api::DataFiles>()?;
    register!(
        m,
        game_api,
        project_name,
        entry_name,
        classify,
        archive_folder,
        is_carrier,
        project_index,
        project_key_for,
        decode_file,
        parse_game_dat,
        parse_map,
        parse_common_events,
        parse_database,
        wolfx_dictionary
    );
    m.add_class::<primitives::RngData>()?;
    m.add_class::<primitives::Cipher>()?;
    m.add_class::<primitives::MsvcRand>()?;
    m.add_class::<primitives::Mt19937>()?;
    m.add_class::<primitives::XorShift32>()?;
    register!(
        m,
        primitives,
        crypt_customrng_a_lot_of_rng_stuff,
        crypt_keystream_aes_key_gen,
        dxa_key_apply,
        crypt_keystream_apply,
        crypt_dxarckey_cc2_calc_dyn,
        crypt_sha512_calc_dyn_salt,
        crypt_dxarckey_cc2_calc_key,
        crypt_protkey_calc_key,
        crypt_dxarckey_v2_calc_key,
        crypt_keystream_calc_salt,
        crypt_customrng_chain,
        rpg_lz4_compress,
        rpg_lz4_compress_bound,
        dxa_key_crc32,
        dxa_key_create_v5,
        dxa_key_create_v8,
        crypt_keystream_crypt_addresses,
        crypt_aes_ctr_xcrypt,
        crypt_customrng_custom_rng1,
        crypt_customrng_custom_rng2,
        crypt_customrng_custom_rng3,
        wolfx_data_offset,
        dxa_lzss_decode,
        dxa_huffman_decode,
        dxa_huffman_decoded_size,
        dxa_lzss_decoded_size,
        crypt_datadecrypt_v3_3_decrypt,
        wolfx_decrypt,
        crypt_dxarckey_v2_decrypt,
        crypt_datadecrypt_v3_5_decrypt,
        crypt_datadecrypt_v2_0_decrypt,
        wolfx_decrypt_blob,
        crypt_sha512_digest,
        pro_dxarc_key,
        dxa_lzss_encode,
        dxa_huffman_encode,
        crypt_datadecrypt_v3_5_encrypt,
        crypt_datadecrypt_v2_0_encrypt,
        crypt_datadecrypt_v3_3_encrypt,
        pro_find_k,
        pro_find_k_in_file,
        crypt_protkey_find_key,
        wolfx_fnv1,
        pro_unprotect_game_dat_update_size,
        rng_gen_mt_seed,
        crypt_sha512_hash,
        crypt_datadecrypt_v3_3_init,
        crypt_dxarckey_v2_init,
        crypt_aes_init_aes128,
        crypt_keystream_init_key,
        crypt_datadecrypt_v3_5_is_protected,
        crypt_is_v35,
        crypt_aes_key_expansion,
        crypt_sha512_pro_v3_aes_size,
        pro_protection_key,
        crypt_datadecrypt_v3_3_rng_decrypt,
        crypt_aes_round_key,
        crypt_customrng_run_chain,
        crypt_keystream_special_key,
        dxa_header_split_path,
        wolfx_static_blob,
        dxa_header_uppercase_name,
        pro_unprotect_v1_dat,
        pro_unprotect_v1_project,
        pro_unprotect_v35_dat,
        pro_unprotect_v35_project,
        wolfx_validate_checksum,
        crypt_protkey_validate_key,
        pro_validate_protection_key,
        crypt_datadecrypt_v3_5_xor_pass
    );
    Ok(())
}
