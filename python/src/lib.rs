//! Expose Wolf archives, game data and saves to Python.
//!
//! ```python
//! from fenriir import Game
//! print(Game.open("Game").archives)
//! ```
#![allow(clippy::needless_pass_by_value)]

use fenriir::{crypt, dxa, game, pro, rpg, wolfx};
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
mod pro_api;
macro_rules! register {
    ($module:ident, $group:ident, $($fun:ident),+) => {
        $($module.add_function(wrap_pyfunction!($group::$fun, $module)?)?;)+
    }
}
#[allow(clippy::too_many_lines)]
#[pymodule(name = "_native")]
fn native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("DXA_DETECT_ARCHIVE_EXTENSIONS", dxa::detect::ARCHIVE_EXTENSIONS)?;
    m.add("DXA_HEADER_ATTRIBUTE_DIRECTORY", dxa::header::ATTRIBUTE_DIRECTORY)?;
    m.add("GAME_BASIC_DATA_FOLDER", game::BASIC_DATA_FOLDER)?;
    m.add("PRO_CARRIER_NAMES", pro::CARRIER_NAMES)?;
    m.add("DXA_DETECT_CC2_PRO_VERSION", dxa::detect::CC2_PRO_VERSION)?;
    m.add("GAME_DATA_FOLDER", game::DATA_FOLDER)?;
    m.add("GAME_GAME_EXE_NAMES", game::GAME_EXE_NAMES)?;
    m.add("RPG_SAVE_HIGHEST_VERSION", rpg::save::HIGHEST_VERSION)?;
    m.add("WOLFX_MAGIC", wolfx::MAGIC)?;
    m.add("RPG_GAME_DAT_MAGIC_STRING", rpg::game_dat::MAGIC_STRING)?;
    m.add("RPG_SAVE_NEWER_VERSION", rpg::save::NEWER_VERSION)?;
    m.add("PRO_UNPROTECT_PROTECTED_FILES", pro::unprotect::PROTECTED_FILES)?;
    m.add("DXA_DETECT_PRO_CRYPT_VERSION", dxa::detect::PRO_CRYPT_VERSION)?;
    m.add("RPG_COMMON_EVENTS_VERSIONS_V35", rpg::common_events::VERSIONS_V35)?;
    m.add("RPG_MAP_VERSION_PACKED", rpg::map::VERSION_PACKED)?;
    m.add("RPG_MAP_VERSION_V35", rpg::map::VERSION_V35)?;
    m.add_class::<archive::Archive>()?;
    m.add_class::<archive::Entry>()?;
    m.add_class::<archive::Builder>()?;
    register!(m, archive, known_keys, key_for, crypt_version, detect);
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
        options_wolf,
        dictionary_harvest,
        dictionary_harvest_decoded,
        file_head_is_directory,
        head_crypt_version,
        head_no_key,
        archive_key_key_buffer,
        command_set_string_id,
        command_set_string_value,
        command_set_variable_id,
        command_set_variable_value,
        command_wolfx_key,
        command_displayed_text,
        command_set_displayed_text,
        command_kind_label,
        command_picture_kind,
        command_pro_feature_kind,
        common_event_fix_pro35_description,
        common_events_validate,
        common_events_dump,
        database_validate,
        database_dump_dat,
        database_dump_project,
        field_is_string,
        type_fix_pro35_description,
        game_dat_validate,
        game_dat_dump,
        game_dat_fix_up,
        map_validate,
        map_dump,
        raw_save_is_utf8,
        raw_save_parse,
        raw_save_dump,
        save_is_utf8,
        save_validate,
        save_dump,
        save_parse,
        save_to_raw,
        save_from_raw,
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
        parse_game_dat,
        parse_map,
        parse_common_events,
        parse_database,
        wolfx_dictionary
    );
    register!(
        m,
        pro_api,
        pro_dxarc_key,
        pro_protection_key,
        pro_unprotect_v1_dat,
        pro_unprotect_v1_project,
        pro_unprotect_v35_dat,
        pro_unprotect_v35_project,
        pro_unprotect_game_dat_update_size,
        pro_validate_protection_key,
        wolfx_decrypt
    );
    Ok(())
}
