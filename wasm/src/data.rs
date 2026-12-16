//! Data files: decoding them, turning them into JavaScript objects and back, and putting the
//! encryption and compression back on.
//!
//! The data model - maps, events, pages, commands, common events, databases, `Game.dat` - is plain
//! data, so a file is parsed into an ordinary JavaScript object and an edited object is written back
//! out as the file's bytes. A parsed value borrows from the decoded buffer it came from, but is
//! turned into a `JsValue` inside the same call, and `serde_wasm_bindgen` only ever produces owned
//! bytes on the way back, which is why none of this needs the handle machinery the C API has.
//!
//! ```js
//! const decoded = new api.Decoded(bytes, api.FileType.Map);
//! const map = decoded.parse();
//! decoded.free();
//! ```

use crate::{
    error::{Failure, Result},
    js::{DumpOptionsParam, from_model, integer, options_or_default, to_model},
};
use fenriir::rpg::{
    coder::{Cursor, Decoded as CoderDecoded, FileType as CoderFileType, Step},
    command::{CommandInfo, CommandKind},
    common_events::{self, CommonEvents},
    database::{self, Database},
    encoder::DataFile,
    game_dat::{self, GameDat},
    map::{self, Map},
    save::{RawSave, Save},
};
use serde::Deserialize;
use wasm_bindgen::prelude::*;

/// Which kind of Wolf data file is being handled, mirroring `fenriir::rpg::coder::FileType`.
#[wasm_bindgen]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileType {
    GameDat,
    CommonEvent,
    DataBase,
    Project,
    Map,
    TileSetData,
}

impl From<FileType> for CoderFileType {
    fn from(file_type: FileType) -> Self {
        match file_type {
            FileType::GameDat => Self::GameDat,
            FileType::CommonEvent => Self::CommonEvent,
            FileType::DataBase => Self::DataBase,
            FileType::Project => Self::Project,
            FileType::Map => Self::Map,
            FileType::TileSetData => Self::TileSetData,
        }
    }
}

impl From<CoderFileType> for FileType {
    fn from(file_type: CoderFileType) -> Self {
        match file_type {
            CoderFileType::GameDat => Self::GameDat,
            CoderFileType::CommonEvent => Self::CommonEvent,
            CoderFileType::DataBase => Self::DataBase,
            CoderFileType::Project => Self::Project,
            CoderFileType::Map => Self::Map,
            CoderFileType::TileSetData => Self::TileSetData,
        }
    }
}

/// What a dump needs to know about the file it will replace.
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DumpOptions {
    /// The file's magic was consumed by decryption, so the writer must not put it back. Take it
    /// from `Decoded#wasEncrypted`. Ignored for a map.
    was_encrypted: Option<bool>,
    /// Strip the Wolf 3.5 Pro protection layer from descriptions (common events, databases) before
    /// writing. `Game.dat`'s size fields are always brought up to date.
    fix_pro35: Option<bool>,
}

impl DumpOptions {
    const FIELDS: [&'static str; 2] = ["wasEncrypted", "fixPro35"];

    fn was_encrypted(&self) -> bool {
        self.was_encrypted.unwrap_or(false)
    }

    fn fix_pro35(&self) -> bool {
        self.fix_pro35.unwrap_or(false)
    }
}



/// A data file with its encryption and compression undone, and everything needed to put them back.
///
/// Owns its bytes, so nothing here borrows from the caller's input. Call `free()` when done.
#[wasm_bindgen]
pub struct Decoded {
    inner: CoderDecoded<'static>,
}

impl Decoded {
    pub(crate) const fn from_coder(inner: CoderDecoded<'static>) -> Self {
        Self { inner }
    }

    pub(crate) const fn inner(&self) -> &CoderDecoded<'static> {
        &self.inner
    }

    pub(crate) fn load(bytes: &[u8], file_type: CoderFileType, proj_key: Option<u16>) -> Result<Self> {
        Ok(Self {
            inner: CoderDecoded::load(bytes, file_type, proj_key)?.into_owned(),
        })
    }

    pub(crate) const fn file_type(&self) -> CoderFileType {
        self.inner.file_type()
    }

    pub(crate) fn cursor(&self) -> Cursor<'_> {
        self.inner.cursor()
    }

    /// A map, the common events or `Game.dat`, parsed.
    fn model(&self) -> Result<JsValue> {
        coder_model(&self.inner)
    }
}

fn coder_model(decoded: &CoderDecoded<'_>) -> Result<JsValue> {
    let mut cursor = decoded.cursor();
    match decoded.file_type() {
        CoderFileType::Map => to_model(&Map::parse(&mut cursor)?),
        CoderFileType::CommonEvent => to_model(&CommonEvents::parse(&mut cursor)?),
        CoderFileType::GameDat => to_model(&GameDat::parse(&mut cursor, decoded.was_encrypted())?),
        CoderFileType::DataBase | CoderFileType::Project | CoderFileType::TileSetData => Err(Failure::out_of_range(
            "a database needs both halves (Decoded.parseDatabase), and a tileset has no parser",
        )),
    }
}

/// A project key from JavaScript, validated as a non-negative 16-bit integer so `NaN`, `Infinity`,
/// fractions, and numbers outside `0..=65535` are refused instead of wrapping.
fn proj_key_arg(key: Option<f64>) -> Result<Option<u16>> {
    key.map(|key| {
        let value = integer(key, "projKey")?;
        u16::try_from(value).map_err(|_| Failure::invalid("projKey must be between 0 and 65535"))
    })
    .transpose()
}

/// The two decoded halves of a database, parsed into one object.
fn database_model(dat: &CoderDecoded<'_>, project: &CoderDecoded<'_>) -> Result<JsValue> {
    if dat.file_type() != CoderFileType::DataBase || project.file_type() != CoderFileType::Project {
        return Err(Failure::out_of_range(
            "database parsing requires a DataBase .dat and a Project .project",
        ));
    }
    to_model(&Database::parse(
        &mut dat.cursor(),
        &mut project.cursor(),
        dat.was_encrypted(),
    )?)
}

#[wasm_bindgen]
impl Decoded {
    /// Decode a data file: undo its encryption and compression, and remember how, without
    /// parsing it.
    ///
    /// `projKey` is only used for `FileType.Project`, which cannot be decoded without the key from
    /// its paired `.dat` - pass the `projKey` of that `.dat`'s `Decoded`, or `projectKey(dat)`.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8], file_type: FileType, proj_key: Option<f64>) -> Result<Decoded> {
        Self::load(bytes, file_type.into(), proj_key_arg(proj_key)?)
    }

    /// The decoded bytes. Each access copies them.
    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> Vec<u8> {
        self.inner.bytes().to_vec()
    }

    /// The bytes that sat in front of the payload after decoding - a leading zero, a Wolf 3.1 key
    /// block, a Wolf 3.3 header. Often empty.
    #[wasm_bindgen(getter)]
    pub fn prefix(&self) -> Vec<u8> {
        self.inner.prefix().to_vec()
    }

    /// Which kind of file this is.
    #[wasm_bindgen(getter, js_name = fileType)]
    pub fn file_type_js(&self) -> FileType {
        self.file_type().into()
    }

    /// Whether the file's text is UTF-8 rather than Shift-JIS.
    #[wasm_bindgen(getter, js_name = isUtf8)]
    pub fn is_utf8(&self) -> bool {
        self.inner.is_utf8()
    }

    /// Whether a decryption step ran, which is what makes a writer leave the magic out: pass it as
    /// `wasEncrypted` to `dump`.
    #[wasm_bindgen(getter, js_name = wasEncrypted)]
    pub fn was_encrypted(&self) -> bool {
        self.inner.was_encrypted()
    }

    /// The key this file's paired `.project` needs, or `undefined` when it carries none.
    #[wasm_bindgen(getter, js_name = projKey)]
    pub fn proj_key_js(&self) -> Option<u16> {
        self.inner.proj_key()
    }

    /// The layers decoding undid, outermost first - the order it undid them: `"projectXor"`
    /// (a `.project`'s XOR against the MSVC `rand()` stream), `"wolf2"` (a crypt header and three
    /// `rand()`-keyed XOR passes), `"wolf33"` (MT19937 plus AES-128-CTR), `"wolf35"` (xorshift32
    /// plus a SHA-512-keyed AES) and `"lz4"`. Empty for a plain file.
    #[wasm_bindgen(getter, unchecked_return_type = "DecodeStep[]")]
    pub fn steps(&self) -> Vec<String> {
        self.inner
            .encoding()
            .steps()
            .iter()
            .map(|step| {
                match step {
                    Step::ProjectXor { .. } => "projectXor",
                    Step::V2_0 { .. } => "wolf2",
                    Step::V3_3 { .. } => "wolf33",
                    Step::V3_5 { .. } => "wolf35",
                    Step::Lz4 { .. } => "lz4",
                }
                .to_owned()
            })
            .collect()
    }

    /// Put every layer back on and return the bytes to write to disk.
    ///
    /// With no `payload` the decoded bytes go back unchanged, which reproduces exactly the file
    /// that was loaded. Pass edited bytes (from `dump`) to get the edited file in its original
    /// encryption and compression. Bytes that open with the magic of a file whose magic decryption
    /// consumed are refused: they were dumped without `wasEncrypted`.
    pub fn encode(&self, payload: Option<Vec<u8>>) -> Result<Vec<u8>> {
        if let Some(payload) = &payload {
            self.inner.check_payload(payload)?;
        }
        let payload = payload.unwrap_or_else(|| self.payload());
        Ok(DataFile::new(payload, self.inner.encoding().clone())
            .with_prefix(self.prefix())
            .finish()?)
    }

    /// Parse a map, the common events or `Game.dat` into a JavaScript object. A database needs both
    /// halves and has `Decoded.parseDatabase`; it and a tileset are rejected here with code
    /// `OutOfRange`.
    pub fn parse(&self) -> Result<JsValue> {
        self.model()
    }

    /// Parse a database from its two decoded halves.
    ///
    /// A database is two files and neither is readable alone: the `.project` holds the schema, the
    /// `.dat` the values, and a Pro `.project` is obfuscated with a key only the `.dat` reveals.
    #[wasm_bindgen(js_name = parseDatabase)]
    pub fn parse_database(dat: &Decoded, project: &Decoded) -> Result<JsValue> {
        database_model(&dat.inner, &project.inner)
    }

    /// Describe every command in a map or a common-event file: where it is, what kind it is, the
    /// text it displays, the variables and strings it sets, the picture or Wolf Pro feature it uses,
    /// and the `.wolfx` key it sets - all that the library's own command helpers know, as an array
    /// of `{ event, page, command, kind, code, indent, displayedText, setString, setVariable,
    /// pictureKind, proFeature, wolfxKey }`. `page` is `undefined` for a common event.
    ///
    /// Rejects other file types with code `OutOfRange`.
    #[wasm_bindgen(unchecked_return_type = "CommandInfo[]")]
    pub fn commands(&self) -> Result<JsValue> {
        let mut cursor = self.cursor();
        match self.file_type() {
            CoderFileType::Map => {
                let map = Map::parse(&mut cursor)?;
                let mut all = Vec::new();
                for event in &map.events {
                    for (page_index, page) in event.pages.iter().enumerate() {
                        all.extend(CommandInfo::list(&page.commands, event.id, Some(page_index), true));
                    }
                }
                to_model(&all)
            }
            CoderFileType::CommonEvent => {
                let events = CommonEvents::parse(&mut cursor)?;
                let mut all = Vec::new();
                for event in &events.events {
                    all.extend(CommandInfo::list(&event.commands, event.id, None, true));
                }
                to_model(&all)
            }
            _ => Err(Failure::out_of_range("only maps and common events carry commands")),
        }
    }
}



/// Undo a data file's own encryption and compression, without keeping any state.
///
/// `projKey` is only used for `FileType.Project` - pass what `projectKey` returned for its `.dat`.
#[wasm_bindgen]
pub fn decode(bytes: &[u8], file_type: FileType, proj_key: Option<f64>) -> Result<Vec<u8>> {
    Ok(CoderDecoded::load(bytes, file_type.into(), proj_key_arg(proj_key)?)?
        .bytes()
        .to_vec())
}

/// The key a database's `.project` half needs, read out of its `.dat`, or `undefined` when the
/// file carries none.
#[wasm_bindgen(js_name = projectKey)]
pub fn project_key(dat: &[u8]) -> Result<Option<u16>> {
    Ok(CoderDecoded::load(dat, CoderFileType::DataBase, None)?.proj_key())
}

/// Parse one data file into a JavaScript object, straight from the bytes the archive held.
///
/// Decoding happens inside. A database needs both halves and has `parseDatabase`; it and a
/// tileset are rejected here with code `OutOfRange`.
#[wasm_bindgen]
pub fn parse(bytes: &[u8], file_type: FileType) -> Result<JsValue> {
    let file_type = CoderFileType::from(file_type);
    if matches!(
        file_type,
        CoderFileType::DataBase | CoderFileType::Project | CoderFileType::TileSetData
    ) {
        return Err(Failure::out_of_range(
            "a database needs both halves (parseDatabase), and a tileset has no parser",
        ));
    }
    coder_model(&CoderDecoded::load(bytes, file_type, None)?)
}

/// Parse a database from both of its files, straight from the bytes the archive held.
///
/// The `.dat` is decoded first, because a Pro `.project` is obfuscated with a key only it reveals.
#[wasm_bindgen(js_name = parseDatabase)]
pub fn parse_database(dat: &[u8], project: &[u8]) -> Result<JsValue> {
    let dat = CoderDecoded::load(dat, CoderFileType::DataBase, None)?;
    let project = CoderDecoded::load(project, CoderFileType::Project, dat.proj_key())?;
    database_model(&dat, &project)
}

/// Write a data file back out from its JavaScript object, as the decoded binary bytes (never
/// text).
///
/// Neither the encryption nor the Wolf 3.5 LZ4 layer is re-applied, so this is what
/// `Decoded#payload` held - hand it to `Decoded#encode` to get what goes on disk. `options` is
/// `{ wasEncrypted, fixPro35 }`, both false by default. Databases are written by
/// `dumpDatabaseDat` and `dumpDatabaseProject`.
#[wasm_bindgen]
pub fn dump(value: JsValue, file_type: FileType, options: Option<DumpOptionsParam>) -> Result<Vec<u8>> {
    let options: DumpOptions = options_or_default(options.map(JsValue::from), &DumpOptions::FIELDS)?;

    Ok(match CoderFileType::from(file_type) {
        CoderFileType::Map => {
            let map: Map<'static> = from_model(value)?;
            map.validate()?;
            map.dump()
        }
        CoderFileType::CommonEvent => {
            let mut events: CommonEvents<'static> = from_model(value)?;
            events.validate()?;
            if options.fix_pro35() {
                events.fix_pro35_descriptions();
            }
            events.dump()
        }
        CoderFileType::GameDat => {
            let mut game_dat: GameDat<'static> = from_model(value)?;
            game_dat.validate()?;
            game_dat.fix_up(options.was_encrypted());
            game_dat.dump(options.was_encrypted())
        }
        CoderFileType::DataBase | CoderFileType::Project | CoderFileType::TileSetData => {
            return Err(Failure::out_of_range(
                "a database is written by dumpDatabaseDat and dumpDatabaseProject, and a tileset has no writer",
            ));
        }
    })
}

fn database_value(value: JsValue, options: &DumpOptions) -> Result<Database<'static>> {
    let mut database: Database<'static> = from_model(value)?;
    database.validate()?;
    if options.fix_pro35() {
        database.fix_pro35_descriptions();
    }
    Ok(database)
}

/// Write a database's `.dat` half (the values) back out. `options` is as for `dump`.
#[wasm_bindgen(js_name = dumpDatabaseDat)]
pub fn dump_database_dat(value: JsValue, options: Option<DumpOptionsParam>) -> Result<Vec<u8>> {
    let options: DumpOptions = options_or_default(options.map(JsValue::from), &DumpOptions::FIELDS)?;
    Ok(database_value(value, &options)?.dump_dat(options.was_encrypted()))
}

/// Write a database's `.project` half (the schema) back out. `options` is as for `dump`.
#[wasm_bindgen(js_name = dumpDatabaseProject)]
pub fn dump_database_project(value: JsValue, options: Option<DumpOptionsParam>) -> Result<Vec<u8>> {
    let options: DumpOptions = options_or_default(options.map(JsValue::from), &DumpOptions::FIELDS)?;
    Ok(database_value(value, &options)?.dump_project())
}



/// The name of a command kind, or `"Other"` for a code the library does not know.
#[wasm_bindgen(js_name = commandKindName)]
pub fn command_kind_name(code: u32) -> String {
    CommandKind::from_code(code).name().to_owned()
}



/// The magic a file type opens with, in its Shift-JIS or UTF-8 form. Rejects types without one
/// (a `.project`, a tileset) with code `OutOfRange`.
#[wasm_bindgen]
pub fn magic(file_type: FileType, is_utf8: bool) -> Result<Vec<u8>> {
    let magic = match CoderFileType::from(file_type) {
        CoderFileType::Map => map::MAGIC,
        CoderFileType::CommonEvent => common_events::MAGIC,
        CoderFileType::DataBase => database::MAGIC,
        CoderFileType::GameDat => game_dat::MAGIC,
        CoderFileType::Project | CoderFileType::TileSetData => {
            return Err(Failure::out_of_range("this file type has no magic"));
        }
    };

    let mut bytes = magic.bytes.to_vec();
    if is_utf8 {
        bytes[magic.utf8_index] = 0x55;
    }
    Ok(bytes)
}



/// Read a `.sav` file into a JavaScript object. Text is a string where it is UTF-8 and a list of
/// bytes where it is not, and keeps the NUL that ends it.
///
/// 64-bit values above `Number.MAX_SAFE_INTEGER` (such as entries in `part4.wide` for version
/// `>= 0x8A`) serialize as `BigInt`.
#[wasm_bindgen(js_name = parseSave)]
pub fn parse_save(bytes: &[u8]) -> Result<JsValue> {
    to_model(&Save::parse(bytes)?)
}

/// Write a save from `parseSave`'s object back, encrypted and ready for the game. An edit that does
/// not fit the format throws.
#[wasm_bindgen(js_name = dumpSave)]
pub fn dump_save(value: JsValue) -> Result<Vec<u8>> {
    let save: Save = from_model(value)?;
    save.validate()?;
    Ok(save.dump())
}

/// A save's decrypted and decompressed payload, not read into records.
#[wasm_bindgen(js_name = savePayload)]
pub fn save_payload(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(RawSave::parse(bytes)?.payload)
}
