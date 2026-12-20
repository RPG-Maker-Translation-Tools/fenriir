//! Inspect event commands and recover WolfX assets.
//!
//! ```python
//! from fenriir.rpg.command import command_info
//! print(command_info(event.commands, 0))
//! ```

use super::*;
use rpg::command::{Command, CommandInfo};
use std::collections::{BTreeMap, BTreeSet};

impl Model for wolfx::Dictionary {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        Ok(Self {
            keys: obj.getattr("keys")?.extract::<BTreeSet<Vec<u8>>>()?,
            string_values: obj
                .getattr("string_values")?
                .extract::<BTreeMap<u32, BTreeSet<Vec<u8>>>>()?,
            int_values: obj.getattr("int_values")?.extract()?,
        })
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        let obj = class!(py, Dictionary).call0()?;
        let keys = pyo3::types::PySet::new(py, self.keys.iter().map(std::vec::Vec::as_slice))?;
        let strings = pyo3::types::PyDict::new(py);
        for (id, items) in &self.string_values {
            strings.set_item(
                *id,
                pyo3::types::PySet::new(py, items.iter().map(std::vec::Vec::as_slice))?,
            )?;
        }
        obj.setattr("keys", keys)?;
        obj.setattr("string_values", strings)?;
        obj.setattr("int_values", &self.int_values)?;
        Ok(obj.unbind())
    }
}
#[pyfunction(signature=(enc,dictionary,hint=None))]
pub fn crack(py: Python<'_>, enc: &[u8], dictionary: &Arg<'_>, hint: Option<&Arg<'_>>) -> PyResult<Object> {
    let dict = wolfx::Dictionary::get(dictionary)?;
    let hint = hint
        .map(|obj| -> PyResult<wolfx::Cracked> {
            Ok(wolfx::Cracked {
                data: Vec::new(),
                data_offset: 0,
                key: Model::get(&obj.getattr("key")?)?,
                magic_str: Model::get(&obj.getattr("magic_str")?)?,
                magic_int: Model::get(&obj.getattr("magic_int")?)?,
            })
        })
        .transpose()?;
    py.detach(|| wolfx::crack(enc, &dict, hint.as_ref())).checked()?.put(py)
}
#[pyfunction(signature=(commands,event,page=None,camel_case=false))]
pub fn command_info(commands: &Arg<'_>, event: u32, page: Option<usize>, camel_case: bool) -> PyResult<String> {
    let commands = Vec::<Command>::get(commands)?;
    serde_json::to_string(&CommandInfo::list(&commands, event, page, camel_case).collect::<Vec<_>>())
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

macro_rules! json_models {
    ($($name:ident => $ty:ty),+ $(,; $($sub:ident => $parent:ty => $pat:pat),+ $(,)?)?) => {
        #[pyfunction]
        pub fn to_json(value:&Arg<'_>)->PyResult<String>{
            let py=value.py();
            $(if value.is_instance(class!(py,$name))?{
                let model=<$ty as Model>::get(value)?;
                return py.detach(||serde_json::to_string(&model)).map_err(|err|PyValueError::new_err(err.to_string()));
            })+
            Err(PyTypeError::new_err("expected a serializable RPG record"))
        }
        #[pyfunction]
        pub fn from_json(cls:&Arg<'_>,data:&str)->PyResult<Object>{
            let py=cls.py();
            $(if cls.is(class!(py,$name)){
                return py.detach(||serde_json::from_str::<$ty>(data)).map_err(|err|PyValueError::new_err(err.to_string()))?.put(py);
            })+
            $($(if cls.is(class!(py,$sub)){
                let value = py.detach(||serde_json::from_str::<$parent>(data)).map_err(|err|PyValueError::new_err(err.to_string()))?;
                if matches!(value, $pat) {
                    return value.put(py);
                }
                return Err(PyValueError::new_err(concat!("expected ", stringify!($sub), " JSON")));
            })+)?
            Err(PyTypeError::new_err("expected a serializable RPG record type"))
        }
    };
}
json_models! {
Command => rpg::command::Command<'_>,
CommandKind => rpg::command::CommandKind,
MoveRoute => rpg::command::MoveRoute<'_>,
RouteCommand => rpg::command::RouteCommand,
CommonEvent => rpg::common_events::CommonEvent<'_>,
CommonEventTail => rpg::common_events::CommonEventTail<'_>,
CommonEvents => rpg::common_events::CommonEvents<'_>,
EventTail => rpg::common_events::EventTail<'_>,
Database => rpg::database::Database<'_>,
Field => rpg::database::Field<'_>,
Row => rpg::database::Row<'_>,
Type => rpg::database::Type<'_>,
GameDat => rpg::game_dat::GameDat<'_>,
Event => rpg::map::Event<'_>,
Map => rpg::map::Map<'_>,
Page => rpg::map::Page<'_>,
SaveGeneration => rpg::save::Generation,
RawSave => rpg::save::RawSave,
Save => rpg::save::Save,
Grid => rpg::save::parts::Grid,
Part1 => rpg::save::parts::Part1,
Part1Block => rpg::save::parts::Part1Block,
Part1Entry => rpg::save::parts::Part1Entry,
Part1Run => rpg::save::parts::Part1Run,
Part2 => rpg::save::parts::Part2,
Part3 => rpg::save::parts::Part3,
Part4 => rpg::save::parts::Part4,
Part5 => rpg::save::parts::Part5,
Part5Item => rpg::save::parts::Part5Item,
Part7 => rpg::save::parts::Part7,
Part7Item => rpg::save::parts::Part7Item,
VersionedTexts => rpg::save::parts::VersionedTexts,
VariableRow => rpg::save::variables::Row,
VariableDatabase => rpg::save::variables::VariableDatabase,
VariableType => rpg::save::variables::VariableType,
Text16 => rpg::save::wire::Text16,
Text32 => rpg::save::wire::Text32,
;
EventTailModern => rpg::common_events::EventTail<'_> => rpg::common_events::EventTail::Modern { .. },
EventTailLegacy => rpg::common_events::EventTail<'_> => rpg::common_events::EventTail::Legacy { .. },
Part7ItemSmall => rpg::save::parts::Part7Item => rpg::save::parts::Part7Item::Small { .. },
Part7ItemLarge => rpg::save::parts::Part7Item => rpg::save::parts::Part7Item::Large { .. },
}
