//! Access fields, rows and save variables on Python records.
//!
//! ```python
//! for field, value in save.variables.types[0].values(0):
//!     print(field, value)
//! ```

use super::*;
fn field_stub(obj: &Arg<'_>) -> PyResult<rpg::database::Field<'static>> {
    Ok(rpg::database::Field {
        name: rpg::bytes::Bytes::default(),
        kind: 0,
        unknown1: rpg::bytes::Bytes::default(),
        string_args: Vec::new(),
        args: Vec::new(),
        default_value: 0,
        index_info: obj.getattr("index_info")?.extract()?,
    })
}
#[pyfunction]
pub fn field_slot(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    use rpg::database::Slot;
    match field_stub(obj)?.slot() {
        Slot::Int(at) => ("int", at).into_py_any(py),
        Slot::Str(at) => ("str", at).into_py_any(py),
        Slot::Unused => Ok(py.None()),
    }
}
#[pyfunction]
pub fn row_get(py: Python<'_>, obj: &Arg<'_>, field: &Arg<'_>) -> PyResult<Object> {
    use rpg::database::Slot;
    match field_stub(field)?.slot() {
        Slot::Int(at) => match obj.getattr("int_values")?.get_item(at) {
            Ok(item) => item.extract::<u32>()?.put(py),
            Err(err) if err.is_instance_of::<PyIndexError>(py) => Ok(py.None()),
            Err(err) => Err(err),
        },
        Slot::Str(at) => match obj.getattr("string_values")?.get_item(at) {
            Ok(item) => Ok(bytes(py, &u8::get_vec(&item)?)),
            Err(err) if err.is_instance_of::<PyIndexError>(py) => Ok(py.None()),
            Err(err) => Err(err),
        },
        Slot::Unused => Ok(py.None()),
    }
}
#[pyfunction]
pub fn variable_type_values(py: Python<'_>, obj: &Arg<'_>, row: usize) -> PyResult<Object> {
    use rpg::save::variables::Value;
    let list = PyList::empty(py);
    let row_obj = match obj.getattr("rows")?.get_item(row) {
        Ok(item) => item,
        Err(err) if err.is_instance_of::<PyIndexError>(py) => return Ok(list.into_any().unbind()),
        Err(err) => return Err(err),
    };
    let var_type = rpg::save::variables::VariableType {
        marker: 0,
        data_id: 0,
        kinds: Model::get(&obj.getattr("kinds")?)?,
        rows: vec![rpg::save::variables::Row::get(&row_obj)?],
    };
    for (index, value) in var_type.values(0) {
        list.append((
            index,
            match value {
                Value::Number(n) => n.put(py)?,
                Value::Text(t) => t.put(py)?,
            },
        ))?;
    }
    Ok(list.into_any().unbind())
}
#[pyfunction]
pub fn pro_key_split(py: Python<'_>, buf: &Arg<'_>) -> PyResult<Object> {
    crypt::dxarckey::ProKey::split(&crypt::KeyBuf::get(buf)?).put(py)
}
#[pyfunction]
pub fn options_wolf(py: Python<'_>) -> PyResult<Object> {
    dxa::builder::Options::wolf().put(py)
}
#[pyfunction]
pub fn name_parse(py: Python<'_>, table: &[u8], at: usize) -> PyResult<Object> {
    crate::archive::parse_name(py, table, at)
}
fn merge_dict_sets<V: Ord, O: for<'py> IntoPyObject<'py>>(
    py: Python<'_>,
    dict_obj: &Arg<'_>,
    entries: &std::collections::BTreeMap<u32, std::collections::BTreeSet<V>>,
    mut convert: impl FnMut(&V) -> O,
) -> PyResult<()> {
    let dict = dict_obj.cast::<pyo3::types::PyDict>()?;
    for (id, items) in entries {
        let set = if let Some(existing) = dict.get_item(*id)? {
            existing.cast_into::<pyo3::types::PySet>()?
        } else {
            let fresh = pyo3::types::PySet::empty(py)?;
            dict.set_item(*id, &fresh)?;
            fresh
        };
        for item in items {
            set.add(convert(item))?;
        }
    }
    Ok(())
}
#[pyfunction]
pub fn dictionary_harvest(py: Python<'_>, obj: &Arg<'_>, commands: &Arg<'_>) -> PyResult<Object> {
    let commands = Vec::<rpg::command::Command>::get(commands)?;
    let mut harvested = wolfx::Dictionary::new();
    harvested.harvest(&commands);
    let keys_obj = obj.getattr("keys")?;
    let keys = keys_obj.cast::<pyo3::types::PySet>()?;
    for key in &harvested.keys {
        keys.add(bytes(py, key))?;
    }
    merge_dict_sets(py, &obj.getattr("string_values")?, &harvested.string_values, |item| {
        bytes(py, item)
    })?;
    merge_dict_sets(py, &obj.getattr("int_values")?, &harvested.int_values, |item| *item)?;
    Ok(py.None())
}
use crate::coder::{Sink, read_cursor};
use rpg::save::wire::Wire;
#[pyfunction]
pub fn file_kind_static_salt(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <crypt::datadecrypt::v3_5::FileKind>::get(obj)?;
    value.static_salt().into_py_any(py)
}
#[pyfunction]
pub fn file_kind_magic(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <crypt::datadecrypt::v3_5::FileKind>::get(obj)?;
    value.magic().into_py_any(py)
}
#[pyfunction]
pub fn file_kind_seed_indices(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <crypt::datadecrypt::v3_5::FileKind>::get(obj)?;
    value.seed_indices().into_py_any(py)
}
#[pyfunction]
pub fn file_head_is_directory(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::FileHead>::get(obj)?;
    value.is_directory().into_py_any(py)
}
#[pyfunction]
pub fn file_head_parse(py: Python<'_>, data: &[u8], at: usize, head: &Arg<'_>) -> PyResult<Object> {
    dxa::header::FileHead::parse(data, at, &dxa::header::Head::get(head)?)
        .checked()?
        .put(py)
}
#[pyfunction]
pub fn file_head_write(py: Python<'_>, obj: &Arg<'_>, generation: &Arg<'_>, version: u16) -> PyResult<Object> {
    let value = <dxa::header::FileHead>::get(obj)?;
    value
        .write(dxa::header::Generation::get(generation)?, version)
        .into_py_any(py)
}
#[pyfunction]
pub fn generation_head_size(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.head_size().into_py_any(py)
}
#[pyfunction]
pub fn generation_key_bytes(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.key_bytes().into_py_any(py)
}
#[pyfunction]
pub fn generation_is_wide(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.is_wide().into_py_any(py)
}
#[pyfunction]
pub fn generation_none(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.none().into_py_any(py)
}
#[pyfunction]
pub fn generation_directory_size(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.directory_size().into_py_any(py)
}
#[pyfunction]
pub fn generation_write_head_size(py: Python<'_>, obj: &Arg<'_>, version: u16) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.write_head_size(version).into_py_any(py)
}
#[pyfunction]
pub fn generation_file_head_size(py: Python<'_>, obj: &Arg<'_>, version: u16) -> PyResult<Object> {
    let value = <dxa::header::Generation>::get(obj)?;
    value.file_head_size(version).into_py_any(py)
}
#[pyfunction]
pub fn generation_for_version(py: Python<'_>, version: u16) -> PyResult<Object> {
    dxa::header::Generation::for_version(version).put(py)
}
#[pyfunction]
pub fn head_crypt_version(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Head>::get(obj)?;
    value.crypt_version().into_py_any(py)
}
#[pyfunction]
pub fn head_no_key(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Head>::get(obj)?;
    value.no_key().into_py_any(py)
}
#[pyfunction]
pub fn head_no_head_press(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Head>::get(obj)?;
    value.no_head_press().into_py_any(py)
}
#[pyfunction]
pub fn head_xors_at_file_offset(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Head>::get(obj)?;
    value.xors_at_file_offset().into_py_any(py)
}
#[pyfunction]
pub fn head_parse(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    dxa::header::Head::parse(data).checked()?.put(py)
}
#[pyfunction]
pub fn head_write(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <dxa::header::Head>::get(obj)?;
    value.write().into_py_any(py)
}
#[pyfunction]
pub fn archive_key_key_buffer(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <pro::ArchiveKey>::get(obj)?;
    value.key_buffer().into_py_any(py)
}
#[pyfunction]
pub fn kind_seed_indices(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <pro::unprotect::Kind>::get(obj)?;
    value.seed_indices().into_py_any(py)
}
#[pyfunction]
pub fn file_type_crypt_header_size(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::coder::FileType>::get(obj)?;
    value.crypt_header_size().into_py_any(py)
}
#[pyfunction]
pub fn file_type_seed_indices(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::coder::FileType>::get(obj)?;
    value.seed_indices().into_py_any(py)
}
#[pyfunction]
pub fn file_type_pro_v3_kind(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::coder::FileType>::get(obj)?;
    value.pro_v3_kind().put(py)
}
#[pyfunction]
pub fn command_set_string_id(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.set_string_id().into_py_any(py)
}
#[pyfunction]
pub fn command_set_string_value(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.set_string_value().into_py_any(py)
}
#[pyfunction]
pub fn command_set_variable_id(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.set_variable_id().into_py_any(py)
}
#[pyfunction]
pub fn command_set_variable_value(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.set_variable_value().into_py_any(py)
}
#[pyfunction]
pub fn command_wolfx_key(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.wolfx_key().into_py_any(py)
}
#[pyfunction]
pub fn command_displayed_text(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.displayed_text().into_py_any(py)
}
#[pyfunction]
pub fn command_set_displayed_text(py: Python<'_>, obj: &Arg<'_>, texts: &Arg<'_>) -> PyResult<Object> {
    let mut value = <rpg::command::Command<'_>>::get(obj)?;
    let target = value.displayed_text_mut();
    let texts = Vec::get(texts)?;
    if target.len() != texts.len() {
        return Err(invalid("displayed text count changed"));
    }
    for (slot, text) in target.iter_mut().zip(texts) {
        *slot = text;
    }
    obj.setattr("string_args", value.string_args.put(py)?)?;
    Ok(py.None())
}
#[pyfunction]
pub fn command_validate(py: Python<'_>, obj: &Arg<'_>, v35: bool) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.validate(v35).checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn command_parse(py: Python<'_>, cursor: &Arg<'_>, v35: bool) -> PyResult<Object> {
    read_cursor(cursor, |cur| rpg::command::Command::parse(cur, v35).checked()?.put(py))
}
#[pyfunction]
pub fn command_dump(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>, v35: bool) -> PyResult<Object> {
    let value = <rpg::command::Command<'_>>::get(obj)?;
    value.validate(v35).checked()?;
    value.dump(&mut sink.extract::<PyRefMut<Sink>>()?.0, v35);
    Ok(py.None())
}
#[pyfunction]
pub fn command_kind_label(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    rpg::command::CommandKind::get(obj)?.name().into_py_any(py)
}
#[pyfunction]
pub fn command_picture_kind(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    match rpg::command::Command::get(obj)?.picture_kind() {
        None => Ok(py.None()),
        Some(value) => {
            let number = match value {
                rpg::command::PictureKind::File => 0,
                rpg::command::PictureKind::FileString => 1,
                rpg::command::PictureKind::Text => 2,
                rpg::command::PictureKind::WindowFile => 3,
                rpg::command::PictureKind::WindowString => 4,
                rpg::command::PictureKind::Other(number) => number,
                _ => return Err(invalid("unknown variant")),
            };
            Ok(class!(py, PictureKind).call1((number,))?.unbind())
        }
    }
}
#[pyfunction]
pub fn command_pro_feature_kind(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    match rpg::command::Command::get(obj)?.pro_feature_kind() {
        None => Ok(py.None()),
        Some(value) => {
            let number = match value {
                rpg::command::ProFeatureKind::ScreenshotJpg => 0,
                rpg::command::ProFeatureKind::CreateFolder => 1,
                rpg::command::ProFeatureKind::FileCopy => 2,
                rpg::command::ProFeatureKind::FileDelete => 3,
                rpg::command::ProFeatureKind::ScreenshotPng => 4,
                rpg::command::ProFeatureKind::StopProcessing => 5,
                rpg::command::ProFeatureKind::GameRestart => 6,
                rpg::command::ProFeatureKind::SetWolfxKey => 7,
                rpg::command::ProFeatureKind::UnsetWolfxKey => 8,
                rpg::command::ProFeatureKind::VibrateGamepad => 9,
                rpg::command::ProFeatureKind::Other(number) => number,
                _ => return Err(invalid("unknown variant")),
            };
            Ok(class!(py, ProFeatureKind).call1((number,))?.unbind())
        }
    }
}
#[pyfunction]
pub fn route_command_parse(py: Python<'_>, cursor: &Arg<'_>) -> PyResult<Object> {
    read_cursor(cursor, |cur| rpg::command::RouteCommand::parse(cur).checked()?.put(py))
}
#[pyfunction]
pub fn route_command_dump(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::command::RouteCommand>::get(obj)?;
    value.dump(&mut sink.extract::<PyRefMut<Sink>>()?.0);
    Ok(py.None())
}
#[pyfunction]
pub fn common_event_fix_pro35_description(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let mut value = <rpg::common_events::CommonEvent<'_>>::get(obj)?;
    value.fix_pro35_description();
    obj.setattr("description", value.description.put(py)?)?;
    Ok(py.None())
}
#[pyfunction]
pub fn common_event_parse(py: Python<'_>, cursor: &Arg<'_>, v35: bool, legacy: bool) -> PyResult<Object> {
    read_cursor(cursor, |cur| {
        rpg::common_events::CommonEvent::parse(cur, v35, legacy)
            .checked()?
            .put(py)
    })
}
#[pyfunction]
pub fn common_event_dump(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>, v35: bool) -> PyResult<Object> {
    let value = <rpg::common_events::CommonEvent<'_>>::get(obj)?;
    value.dump(&mut sink.extract::<PyRefMut<Sink>>()?.0, v35);
    Ok(py.None())
}
#[pyfunction]
pub fn common_events_validate(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::common_events::CommonEvents<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn common_events_dump(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::common_events::CommonEvents<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump())))
}
#[pyfunction]
pub fn common_events_parse(py: Python<'_>, cursor: &Arg<'_>) -> PyResult<Object> {
    read_cursor(cursor, |cur| {
        rpg::common_events::CommonEvents::parse(cur).checked()?.put(py)
    })
}
#[pyfunction]
pub fn common_events_write(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::common_events::CommonEvents<'_>>::get(obj)?;
    value.validate().checked()?;
    value.write(&mut sink.extract::<PyRefMut<Sink>>()?.0);
    Ok(py.None())
}
#[pyfunction]
pub fn database_validate(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::database::Database<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn database_dump_dat(py: Python<'_>, obj: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    let value = <rpg::database::Database<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump_dat(was_encrypted))))
}
#[pyfunction]
pub fn database_dump_project(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::database::Database<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump_project())))
}
#[pyfunction]
pub fn database_parse(py: Python<'_>, cursor: &Arg<'_>, project: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    crate::coder::read_database(py, cursor, project, was_encrypted)
}
#[pyfunction]
pub fn field_is_string(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    field_stub(obj)?.is_string().into_py_any(py)
}
#[pyfunction]
pub fn type_fix_pro35_description(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let mut value = <rpg::database::Type<'_>>::get(obj)?;
    value.fix_pro35_description();
    obj.setattr("description", value.description.put(py)?)?;
    Ok(py.None())
}
#[pyfunction]
pub fn game_dat_validate(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::game_dat::GameDat<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn game_dat_dump(py: Python<'_>, obj: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    let value = <rpg::game_dat::GameDat<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump(was_encrypted))))
}
#[pyfunction]
pub fn game_dat_fix_up(py: Python<'_>, obj: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    let mut value = <rpg::game_dat::GameDat<'_>>::get(obj)?;
    value.fix_up(was_encrypted);
    obj.setattr("file_size", value.file_size.put(py)?)?;
    obj.setattr("int_offset1", value.int_offset1.put(py)?)?;
    obj.setattr("int_offset2", value.int_offset2.put(py)?)?;
    obj.setattr("parsed_len", value.parsed_len.put(py)?)?;
    Ok(py.None())
}
#[pyfunction]
pub fn game_dat_parse(py: Python<'_>, cursor: &Arg<'_>, was_encrypted: bool) -> PyResult<Object> {
    read_cursor(cursor, |cur| {
        rpg::game_dat::GameDat::parse(cur, was_encrypted).checked()?.put(py)
    })
}
#[pyfunction]
pub fn event_parse(py: Python<'_>, cursor: &Arg<'_>, v35: bool) -> PyResult<Object> {
    read_cursor(cursor, |cur| rpg::map::Event::parse(cur, v35).checked()?.put(py))
}
#[pyfunction]
pub fn event_dump(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>, v35: bool) -> PyResult<Object> {
    let value = <rpg::map::Event<'_>>::get(obj)?;
    value.dump(&mut sink.extract::<PyRefMut<Sink>>()?.0, v35);
    Ok(py.None())
}
#[pyfunction]
pub fn map_validate(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::map::Map<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn map_dump(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::map::Map<'_>>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump())))
}
#[pyfunction]
pub fn map_parse(py: Python<'_>, cursor: &Arg<'_>) -> PyResult<Object> {
    read_cursor(cursor, |cur| rpg::map::Map::parse(cur).checked()?.put(py))
}
#[pyfunction]
pub fn map_write(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::map::Map<'_>>::get(obj)?;
    value.validate().checked()?;
    value.write(&mut sink.extract::<PyRefMut<Sink>>()?.0);
    Ok(py.None())
}
#[pyfunction]
pub fn page_parse(py: Python<'_>, cursor: &Arg<'_>, v35: bool) -> PyResult<Object> {
    read_cursor(cursor, |cur| rpg::map::Page::parse(cur, v35).checked()?.put(py))
}
#[pyfunction]
pub fn page_dump(py: Python<'_>, obj: &Arg<'_>, sink: &Arg<'_>, v35: bool) -> PyResult<Object> {
    let value = <rpg::map::Page<'_>>::get(obj)?;
    value.dump(&mut sink.extract::<PyRefMut<Sink>>()?.0, v35);
    Ok(py.None())
}
#[pyfunction]
pub fn raw_save_is_utf8(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::RawSave>::get(obj)?;
    value.is_utf8().into_py_any(py)
}
#[pyfunction]
pub fn raw_save_parse(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    py.detach(|| rpg::save::RawSave::parse(data)).checked()?.put(py)
}
#[pyfunction]
pub fn raw_save_dump(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::RawSave>::get(obj)?;
    value.dump().into_py_any(py)
}
#[pyfunction]
pub fn save_is_utf8(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::Save>::get(obj)?;
    value.is_utf8().into_py_any(py)
}
#[pyfunction]
pub fn save_validate(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::Save>::get(obj)?;
    value.validate().checked()?;
    Ok(py.None())
}
#[pyfunction]
pub fn save_dump(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::Save>::get(obj)?;
    value.validate().checked()?;
    Ok(bytes(py, &py.detach(|| value.dump())))
}
#[pyfunction]
pub fn save_parse(py: Python<'_>, data: &[u8]) -> PyResult<Object> {
    py.detach(|| rpg::save::Save::parse(data)).checked()?.put(py)
}
#[pyfunction]
pub fn save_to_raw(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let value = <rpg::save::Save>::get(obj)?;
    value.validate().checked()?;
    value.to_raw().put(py)
}
#[pyfunction]
pub fn save_from_raw(py: Python<'_>, raw: &Arg<'_>) -> PyResult<Object> {
    rpg::save::Save::from_raw(&rpg::save::RawSave::get(raw)?)
        .checked()?
        .put(py)
}

macro_rules! wire {
    ($ty:path, $read:ident, $validate:ident, $write:ident) => {
        #[pyfunction]
        pub fn $read(py: Python<'_>, cursor: &Arg<'_>, version: u16) -> PyResult<Object> {
            read_cursor(cursor, |cur| <$ty>::read(cur, version).checked()?.put(py))
        }
        #[pyfunction]
        pub fn $validate(obj: &Arg<'_>, version: u16) -> PyResult<()> {
            <$ty>::get(obj)?.validate(version).checked()
        }
        #[pyfunction]
        pub fn $write(obj: &Arg<'_>, mut sink: PyRefMut<'_, Sink>, version: u16) -> PyResult<()> {
            let value = <$ty>::get(obj)?;
            value.validate(version).checked()?;
            value.write(&mut sink.0, version);
            Ok(())
        }
    };
}
wire!(rpg::save::parts::Grid, grid_read, grid_validate, grid_write);
wire!(rpg::save::parts::Part1, part1_read, part1_validate, part1_write);
wire!(
    rpg::save::parts::Part1Block,
    part1_block_read,
    part1_block_validate,
    part1_block_write
);
wire!(
    rpg::save::parts::Part1Entry,
    part1_entry_read,
    part1_entry_validate,
    part1_entry_write
);
wire!(
    rpg::save::parts::Part1Run,
    part1_run_read,
    part1_run_validate,
    part1_run_write
);
wire!(rpg::save::parts::Part2, part2_read, part2_validate, part2_write);
wire!(rpg::save::parts::Part3, part3_read, part3_validate, part3_write);
wire!(rpg::save::parts::Part4, part4_read, part4_validate, part4_write);
wire!(rpg::save::parts::Part5, part5_read, part5_validate, part5_write);
wire!(
    rpg::save::parts::Part5Item,
    part5_item_read,
    part5_item_validate,
    part5_item_write
);
wire!(rpg::save::parts::Part7, part7_read, part7_validate, part7_write);
wire!(
    rpg::save::parts::Part7Item,
    part7_item_read,
    part7_item_validate,
    part7_item_write
);
wire!(
    rpg::save::parts::VersionedTexts,
    versioned_texts_read,
    versioned_texts_validate,
    versioned_texts_write
);
wire!(
    rpg::save::variables::VariableDatabase,
    variable_database_read,
    variable_database_validate,
    variable_database_write
);
wire!(
    rpg::save::variables::VariableType,
    variable_type_read,
    variable_type_validate,
    variable_type_write
);
wire!(rpg::save::wire::Text16, text16_read, text16_validate, text16_write);
wire!(rpg::save::wire::Text32, text32_read, text32_validate, text32_write);
#[pyfunction]
pub fn cracked_payload(py: Python<'_>, obj: &Arg<'_>) -> PyResult<Object> {
    let offset: usize = obj.getattr("data_offset")?.extract()?;
    let data = obj.getattr("data")?;
    if let Ok(raw) = data.cast::<PyBytes>() {
        let slice = raw.as_bytes();
        return Ok(bytes(py, &slice[offset.min(slice.len())..]));
    }
    let vec = u8::get_vec(&data)?;
    Ok(bytes(py, &vec[offset.min(vec.len())..]))
}
