//! Convert typed Wolf records between Python and Rust.
//!
//! ```python
//! from fenriir.rpg import from_json, to_json
//! copy = from_json(type(world), to_json(world))
//! ```

use super::*;
use rpg::{bytes::Bytes, save::wire::*};

pub trait Model: Sized {
    fn get(obj: &Arg<'_>) -> PyResult<Self>;
    fn put(&self, py: Python<'_>) -> PyResult<Object>;
    fn put_slice(items: &[Self], py: Python<'_>) -> PyResult<Object> {
        let list = PyList::empty(py);
        for item in items {
            list.append(item.put(py)?)?;
        }
        Ok(list.into_any().unbind())
    }
    fn get_vec(obj: &Arg<'_>) -> PyResult<Vec<Self>> {
        let mut values = Vec::with_capacity(obj.cast::<PyList>().map_or(0, PyListMethods::len));
        for item in obj.try_iter()? {
            values.push(Self::get(&item?)?);
        }
        Ok(values)
    }
}

macro_rules! simple {
    ($($typ:ty),*) => {$(impl Model for $typ {
        fn get(obj: &Arg<'_>) -> PyResult<Self> { obj.extract() }
        fn put(&self, py: Python<'_>) -> PyResult<Object> { self.into_py_any(py) }
    })*};
}
simple!(u16, u32, u64, i32, usize, bool);
impl Model for u8 {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        obj.extract()
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        self.into_py_any(py)
    }
    fn put_slice(items: &[Self], py: Python<'_>) -> PyResult<Object> {
        Ok(bytes(py, items))
    }
    fn get_vec(obj: &Arg<'_>) -> PyResult<Vec<Self>> {
        if let Ok(bytes) = obj.cast::<PyBytes>() {
            Ok(bytes.as_bytes().to_vec())
        } else if let Ok(array) = obj.cast::<pyo3::types::PyByteArray>() {
            Ok(array.to_vec())
        } else {
            Ok(obj.extract::<&[Self]>()?.to_vec())
        }
    }
}
impl Model for Bytes<'_> {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        Ok(Self::owned(u8::get_vec(obj)?))
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        Ok(bytes(py, self.as_slice()))
    }
}
impl<T: Model> Model for Vec<T> {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        T::get_vec(obj)
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        T::put_slice(self, py)
    }
}
impl<T: Model, const N: usize> Model for [T; N] {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        T::get_vec(obj)?
            .try_into()
            .map_err(|_| PyValueError::new_err(format!("expected {N} elements")))
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        T::put_slice(self, py)
    }
}
impl<T: Model> Model for Option<T> {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        if obj.is_none() { Ok(None) } else { T::get(obj).map(Some) }
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        self.as_ref().map_or_else(|| Ok(py.None()), |x| x.put(py))
    }
}
impl<T: Model> Model for Box<T> {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        T::get(obj).map(Self::new)
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        (**self).put(py)
    }
}
macro_rules! list {
    ($($name:ident),*) => {$(impl<T: Model> Model for $name<T> {
        fn get(obj: &Arg<'_>) -> PyResult<Self> { Vec::get(obj).map(Self) }
        fn put(&self, py: Python<'_>) -> PyResult<Object> { self.0.put(py) }
    })*};
}
list!(List8, List16, List32);
impl<const N: usize> Model for Block<N> {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        Vec::get(obj).map(Self)
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        self.0.put(py)
    }
}

macro_rules! class {
    ($py:expr,$name:ident) => {{
        static CLASS: pyo3::sync::PyOnceLock<Object> = pyo3::sync::PyOnceLock::new();
        CLASS
            .get_or_try_init($py, || -> PyResult<Object> {
                Ok($py.import("fenriir._models")?.getattr(stringify!($name))?.unbind())
            })?
            .bind($py)
    }};
}
macro_rules! record {
    ($ty:ty, $name:ident, $($field:ident),+) => {
        impl Model for $ty {
            fn get(obj: &Arg<'_>) -> PyResult<Self> {
                Ok(Self { $($field: Model::get(&obj.getattr(stringify!($field))?)?),+ })
            }
            fn put(&self, py: Python<'_>) -> PyResult<Object> {
                let args = pyo3::types::PyTuple::new(py, [$(self.$field.put(py)?),+])?;
                Ok(class!(py, $name).call1(args)?.unbind())
            }
        }
    };
}
macro_rules! unit_enum {
    ($ty:ty, $name:ident, $($variant:ident),+) => {
        impl Model for $ty {
            fn get(obj: &Arg<'_>) -> PyResult<Self> {
                match obj.getattr("value")?.extract::<String>()?.as_str() {
                    $(stringify!($variant) => Ok(Self::$variant),)+
                    _ => Err(invalid(concat!("unknown ", stringify!($name)))),
                }
            }
            fn put(&self, py: Python<'_>) -> PyResult<Object> {
                let name = match self { $(Self::$variant => stringify!($variant)),+ };
                Ok(class!(py, $name).call1((name,))?.unbind())
            }
        }
    };
}
macro_rules! variants {
    ($ty:ty, $($var:ident => $name:ident { $($field:ident),+ }),+) => {
        impl Model for $ty {
            fn get(obj: &Arg<'_>) -> PyResult<Self> {
                $(if obj.is_instance(class!(obj.py(), $name))? {
                    return Ok(Self::$var { $($field: Model::get(&obj.getattr(stringify!($field))?)?),+ });
                })+
                Err(PyTypeError::new_err(concat!("expected ", stringify!($ty))))
            }
            fn put(&self, py: Python<'_>) -> PyResult<Object> {
                match self {
                    $(Self::$var { $($field),+ } => Ok(class!(py, $name).call1(($($field.put(py)?,)+))?.unbind())),+
                }
            }
        }
    };
}
macro_rules! single {
    ($ty:ty,$name:ident) => {
        impl Model for $ty {
            fn get(obj: &Arg<'_>) -> PyResult<Self> {
                Ok(Self(Model::get(&obj.getattr("raw")?)?))
            }
            fn put(&self, py: Python<'_>) -> PyResult<Object> {
                Ok(class!(py, $name).call1((self.0.put(py)?,))?.unbind())
            }
        }
    };
}
single!(Text16, Text16);
single!(Text32, Text32);
single!(rpg::save::parts::VersionedTexts, VersionedTexts);
impl Model for crypt::KeyBuf {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        let data = u8::get_vec(obj)?;
        if data.len() > Self::CAPACITY {
            return Err(invalid("key too long"));
        }
        let mut key = Self::new();
        for byte in data {
            key.push(byte);
        }
        Ok(key)
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        Ok(bytes(py, self.as_slice()))
    }
}
record!(
    crypt::datadecrypt::v3_3::Crypt,
    V33Crypt,
    key_bytes,
    seed_bytes,
    data_size
);
unit_enum!(
    crypt::datadecrypt::v3_5::FileKind,
    FileKind,
    GameDat,
    CommonEvent,
    DataBase,
    TileSetData
);
record!(crypt::dxarckey::ProKey, ProKey, key, pro_key);
record!(crypt::dxarckey::v2::Crypt, V2Crypt, key_bytes, seed_bytes, data_size);
record!(dxa::builder::Dir, Dir, name, attributes, time, children);
record!(dxa::builder::File, File, name, attributes, time, data);
record!(
    dxa::builder::Options,
    Options,
    press,
    max_press,
    always_huffman,
    huffman_encode_kb,
    no_key
);
record!(
    dxa::header::FileHead,
    FileHead,
    name_address,
    attributes,
    data_address,
    data_size,
    time,
    press_data_size,
    huff_press_data_size
);
unit_enum!(dxa::header::Generation, Generation, V5, V6, V8);
record!(
    dxa::header::Head,
    Head,
    version,
    generation,
    head_size,
    data_start,
    name_table_start,
    file_table_start,
    dir_table_start,
    char_code_format,
    flags,
    huffman_encode_kb,
    reserve
);
record!(pro::ArchiveKey, ArchiveKey, version, crypt_version, key, pro_key);
unit_enum!(pro::ProVersion, ProVersion, V1, V2, Cc2, V35);
unit_enum!(pro::unprotect::Kind, Kind, GameDat, CommonEvent, Other);
unit_enum!(
    rpg::coder::FileType,
    FileType,
    GameDat,
    CommonEvent,
    DataBase,
    Project,
    Map,
    TileSetData
);
variants!(rpg::coder::Step,ProjectXor=>StepProjectXor{key},V2_0=>StepV2_0{header,seed_indices},V3_3=>StepV3_3{seed_indices},V3_5=>StepV3_5{header,kind},Lz4=>StepLz4{header_len});
record!(
    rpg::command::Command<'_>,
    Command,
    kind,
    args,
    string_args,
    indent,
    move_route,
    terminator,
    v35_unknown
);
impl Model for rpg::command::CommandKind {
    fn get(obj: &Arg<'_>) -> PyResult<Self> {
        Ok(Self::from_code(obj.extract()?))
    }
    fn put(&self, py: Python<'_>) -> PyResult<Object> {
        Ok(class!(py, CommandKind).call1((self.code(),))?.unbind())
    }
}
record!(rpg::command::MoveRoute<'_>, MoveRoute, unknown, flags, route);
record!(rpg::command::RouteCommand, RouteCommand, id, args);
record!(
    rpg::common_events::CommonEvent<'_>,
    CommonEvent,
    id,
    unknown1,
    unknown2,
    name,
    commands,
    unknown11,
    description,
    unknown3,
    unknown4,
    unknown5,
    unknown6,
    tail
);
record!(
    rpg::common_events::CommonEventTail<'_>,
    CommonEventTail,
    unknown10,
    unknown12
);
record!(
    rpg::common_events::CommonEvents<'_>,
    CommonEvents,
    is_utf8,
    legacy,
    version,
    events,
    terminator
);
variants!(rpg::common_events::EventTail<'_>,Modern=>EventTailModern{unknown7,unknown8,unknown9,extra},Legacy=>EventTailLegacy{unknown7});
record!(rpg::database::Database<'_>, Database, is_utf8, version, types);
record!(
    rpg::database::Field<'_>,
    Field,
    name,
    kind,
    unknown1,
    string_args,
    args,
    default_value,
    index_info
);
record!(rpg::database::Row<'_>, Row, name, int_values, string_values);
record!(
    rpg::database::Type<'_>,
    Type,
    name,
    description,
    fields,
    rows,
    trailing_row_names,
    field_type_list_size,
    unknown1,
    unknown2,
    fields_size,
    extra_index_info
);
record!(
    rpg::game_dat::GameDat<'_>,
    GameDat,
    is_utf8,
    unknown1,
    string_count,
    title,
    magic_string,
    decrypt_key,
    font,
    sub_fonts,
    default_pc_graphic,
    title_plus,
    road_img,
    gauge_img,
    start_up_msg,
    title_msg,
    unknown_string14,
    file_size,
    unknown_size,
    unknown_word_data,
    int_offset1,
    int_offset2,
    unknown2,
    parsed_len
);
record!(rpg::map::Event<'_>, Event, id, name, x, y, pages);
record!(
    rpg::map::Map<'_>,
    Map,
    is_utf8,
    legacy,
    version,
    unknown2,
    unknown3,
    tileset_id,
    width,
    height,
    unknown4,
    layers,
    tiles,
    events
);
record!(
    rpg::map::Page<'_>,
    Page,
    unknown1,
    graphic_name,
    graphic_direction,
    graphic_frame,
    graphic_opacity,
    graphic_render_mode,
    conditions,
    movement,
    flags,
    route_flags,
    route,
    commands,
    features,
    shadow_graphic_num,
    collision_width,
    collision_height,
    page_transfer
);
unit_enum!(rpg::save::Generation, SaveGeneration, Seeded, Compressed);
record!(rpg::save::RawSave, RawSave, header, payload, generation);
record!(
    rpg::save::Save,
    Save,
    header,
    generation,
    name,
    version,
    part1,
    part2,
    part3,
    part4,
    part5,
    variables,
    part7
);
record!(rpg::save::parts::Grid, Grid, rows, cols, cells);
record!(
    rpg::save::parts::Part1,
    Part1,
    v1,
    v2,
    v3,
    grid,
    name,
    texts,
    values,
    values_old,
    entries,
    v9_19,
    values2
);
record!(rpg::save::parts::Part1Block, Part1Block, v1_6, runs);
record!(
    rpg::save::parts::Part1Entry,
    Part1Entry,
    v1_4,
    v5,
    v6,
    name,
    v7_10,
    v11,
    v12,
    block1,
    block2,
    v13_18,
    v19_21,
    values,
    v23_24,
    v25_28,
    v29,
    v30_32,
    texts,
    v34,
    v35,
    v36,
    v37,
    v38,
    v39
);
record!(rpg::save::parts::Part1Run, Part1Run, v1, values, flags);
record!(
    rpg::save::parts::Part2,
    Part2,
    v1,
    v2,
    v3_21,
    v22_24,
    v25,
    v26_28,
    v29_37,
    v38,
    v39,
    v40_41,
    v42_45,
    v46_48,
    v49,
    v50,
    v51,
    v52_53,
    v54_55,
    v56,
    texts1,
    values1,
    v59_63,
    v64_69,
    v70,
    text1,
    text2,
    v71,
    v72_74,
    text3,
    v75_77,
    text4,
    v78_80,
    text5,
    text6,
    v81,
    v82,
    text7,
    text8,
    text9,
    v83,
    v84,
    v85,
    v86,
    v87,
    v88_89,
    v90,
    v91,
    v92_95,
    v96,
    v97,
    v98_101,
    values2,
    v102_105,
    text10,
    texts2,
    v107_120,
    table,
    v121_122,
    v123,
    v124_127
);
record!(
    rpg::save::parts::Part3,
    Part3,
    v1,
    groups,
    lists,
    texts_old,
    texts,
    rows,
    names_old,
    names
);
record!(rpg::save::parts::Part4, Part4, first, entries, v2, v3, values, wide);
record!(rpg::save::parts::Part5, Part5, flags, items);
record!(
    rpg::save::parts::Part5Item,
    Part5Item,
    v1,
    v2,
    v3,
    v4,
    v5,
    v6,
    name,
    v7_18,
    pairs,
    v19_36,
    v37,
    v38_39,
    quad1,
    quad2,
    v40_43,
    v44_48,
    v49_54,
    v55_60,
    v61_63,
    v64_69,
    v70_84,
    v85_89,
    lists,
    v91_97
);
record!(rpg::save::parts::Part7, Part7, flag, items);
variants!(rpg::save::parts::Part7Item,Small=>Part7ItemSmall{tag,value},Large=>Part7ItemLarge{tag,value});
record!(rpg::save::variables::Row, VariableRow, numbers, strings);
record!(rpg::save::variables::VariableDatabase, VariableDatabase, v1, types);
record!(
    rpg::save::variables::VariableType,
    VariableType,
    marker,
    data_id,
    kinds,
    rows
);
record!(wolfx::Cracked, Cracked, data, data_offset, key, magic_str, magic_int);
