//! Inspect instructions from map pages and common events. [`Command::displayed_text`]
//! selects player-facing text. Use [`Command::displayed_text_mut`] to replace those
//! fields without touching script arguments.
//!
//! ```
//! use fenriir::rpg::{bytes::Bytes, command::Command};
//!
//! fn translate(command: &mut Command<'_>) {
//!     for text in command.displayed_text_mut() {
//!         if text.as_slice() == b"Start" {
//!             *text = Bytes::borrowed(b"Begin");
//!         }
//!     }
//! }
//! ```

use crate::{
    error::WolfError,
    rpg::{
        bytes::Bytes,
        coder::{Cursor, Sink},
    },
};
use alloc::vec::Vec;

/// The byte that ends an ordinary command.
const TERMINATOR: u8 = 0x00;
/// The byte that ends a command carrying a movement route.
const ROUTE_TERMINATOR: u8 = 0x01;

/// What a command does.
///
/// Only the codes that matter to a reader are named; anything else keeps its number in
/// [`CommandKind::Other`]. The numbering is Wolf's.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum CommandKind {
    /// Show a message. Its text is string argument 0.
    Message,
    /// Offer choices. Every string argument is displayed.
    Choices,
    /// Set a string variable. Its value is string argument 0.
    SetString,
    /// Set a numeric variable.
    SetVariable,
    /// Branch on a string's value. Every string argument is displayed.
    StringCondition,
    /// Show or manipulate a picture. Only carries text when its type says so.
    Picture,
    /// Move an event, which brings a movement route with it.
    Move,
    /// Read or write a database field. Its text is string argument 0.
    Database,
    /// Call a common event by name. String arguments 1 through 3 are displayed.
    CommonEventByName,
    /// A Wolf Pro feature, including the WolfX decryption key command.
    ProFeature,
    /// Anything else.
    Other(u32),
}

impl CommandKind {
    /// The kind for a raw command code.
    #[must_use]
    pub const fn from_code(code: u32) -> Self {
        match code {
            101 => Self::Message,
            102 => Self::Choices,
            121 => Self::SetVariable,
            122 => Self::SetString,
            112 => Self::StringCondition,
            150 => Self::Picture,
            201 => Self::Move,
            250 => Self::Database,
            300 => Self::CommonEventByName,
            1000 => Self::ProFeature,
            other => Self::Other(other),
        }
    }

    /// A stable name for this kind, for output a human reads.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Message => "Message",
            Self::Choices => "Choices",
            Self::StringCondition => "StringCondition",
            Self::SetVariable => "SetVariable",
            Self::SetString => "SetString",
            Self::Picture => "Picture",
            Self::Move => "Move",
            Self::Database => "Database",
            Self::CommonEventByName => "CommonEventByName",
            Self::ProFeature => "ProFeature",
            Self::Other(_) => "Other",
        }
    }

    /// The raw command code.
    #[must_use]
    pub const fn code(self) -> u32 {
        match self {
            Self::Message => 101,
            Self::Choices => 102,
            Self::StringCondition => 112,
            Self::SetVariable => 121,
            Self::SetString => 122,
            Self::Picture => 150,
            Self::Move => 201,
            Self::Database => 250,
            Self::CommonEventByName => 300,
            Self::ProFeature => 1000,
            Self::Other(code) => code,
        }
    }
}

/// One step of a movement route.
///
/// Entirely generic - Wolf gives route steps no per-id structure at all.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct RouteCommand {
    /// Which movement this is.
    pub id: u8,
    /// Its arguments.
    pub args: Vec<u32>,
}

impl RouteCommand {
    /// The two bytes that end every route step.
    const TERMINATOR: [u8; 2] = [0x01, 0x00];

    /// Read one route step.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] or [`WolfError::Malformed`] if the terminator is missing.
    pub fn parse(cursor: &mut Cursor<'_>) -> Result<Self, WolfError> {
        let id = cursor.u8()?;
        let count = cursor.u8()? as usize;
        let args = (0..count).map(|_| cursor.u32()).collect::<Result<_, _>>()?;

        cursor.expect(&Self::TERMINATOR, "route command terminator")?;

        Ok(Self { id, args })
    }

    pub(crate) const fn validate(&self) -> Result<(), WolfError> {
        WolfError::require(self.args.len() <= 0xFF, "route step: more than 255 arguments")
    }

    /// Write one route step back.
    pub fn dump(&self, sink: &mut Sink) {
        sink.u8(self.id);
        sink.u8(self.args.len() as u8);
        for arg in &self.args {
            sink.u32(*arg);
        }
        sink.bytes(&Self::TERMINATOR);
    }
}

/// The extra data a movement command carries after its terminator.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct MoveRoute<'a> {
    /// Five bytes whose meaning is not known; kept so the command can be written back.
    pub unknown: Bytes<'a>,
    /// Movement flags.
    pub flags: u8,
    /// The route itself.
    pub route: Vec<RouteCommand>,
}

/// One event command.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct Command<'a> {
    /// What the command does.
    pub kind: CommandKind,
    /// Integer arguments.
    pub args: Vec<u32>,
    /// String arguments, as raw bytes - see [`Cursor::read_str`].
    pub string_args: Vec<Bytes<'a>>,
    /// How deeply the command is nested.
    pub indent: u8,
    /// The movement route, when this command carries one.
    pub move_route: Option<MoveRoute<'a>>,
    /// The terminator byte, preserved.
    ///
    /// It is `0x01` when a movement route follows and `0x00` otherwise - except for a
    /// [`CommandKind::Move`], which carries a route either way, so its terminator cannot be
    /// worked out from the rest of the command.
    pub terminator: u8,
    /// Bytes Wolf 3.5 appends to every command, preserved verbatim.
    pub v35_unknown: Bytes<'a>,
}

impl<'a> Command<'a> {
    /// Read one command.
    ///
    /// `v35` says whether the file is a Wolf 3.5 one, which appends a length-prefixed blob to
    /// every command. Nothing in the command itself indicates that, so it has to come from the
    /// file's version.
    ///
    /// # Errors
    ///
    /// [`WolfError::Truncated`] at the end of the data, and [`WolfError::Malformed`] for a
    /// terminator that is neither `0x00` nor `0x01`, or an argument count of zero.
    pub fn parse(cursor: &mut Cursor<'a>, v35: bool) -> Result<Self, WolfError> {
        // The stored count includes the command code itself, so it is never zero - and a zero would
        // be written back as one.
        let offset = cursor.offset() as u32;
        let arg_count = cursor.u8()?.checked_sub(1).ok_or(WolfError::Malformed {
            what: "command argument count",
            offset,
        })? as usize;
        let kind = CommandKind::from_code(cursor.u32()?);

        let args = (0..arg_count).map(|_| cursor.u32()).collect::<Result<Vec<_>, _>>()?;

        let indent = cursor.u8()?;

        let string_count = cursor.u8()? as usize;
        let string_args = (0..string_count)
            .map(|_| cursor.read_str().map(Bytes::from))
            .collect::<Result<Vec<_>, _>>()?;

        let offset = cursor.offset() as u32;
        let terminator = cursor.u8()?;

        // A route follows either when the terminator says so - whatever the command code is -
        // or when the command is a Move, even with an ordinary terminator.
        let has_route = terminator == ROUTE_TERMINATOR || kind == CommandKind::Move;
        if terminator != TERMINATOR && terminator != ROUTE_TERMINATOR {
            return Err(WolfError::Malformed {
                what: "command terminator",
                offset,
            });
        }

        let move_route = if has_route {
            let unknown = cursor.bytes(5)?;
            let flags = cursor.u8()?;
            let count = cursor.u32()? as usize;
            let route = (0..count)
                .map(|_| RouteCommand::parse(cursor))
                .collect::<Result<_, _>>()?;

            Some(MoveRoute {
                unknown: unknown.into(),
                flags,
                route,
            })
        } else {
            None
        };

        let v35_unknown = if v35 {
            let size = cursor.u8()? as usize;
            Bytes::from(cursor.bytes(size)?)
        } else {
            Bytes::default()
        };

        Ok(Self {
            kind,
            args,
            string_args,
            indent,
            move_route,
            terminator,
            v35_unknown,
        })
    }

    /// Check that [`Command::dump`] can write this command so that it reads back as it is.
    ///
    /// # Errors
    ///
    /// [`WolfError::Invalid`] naming the first field that does not fit the format.
    pub fn validate(&self, v35: bool) -> Result<(), WolfError> {
        // The stored count is a byte, and includes the command code itself.
        WolfError::require(self.args.len() < 0xFF, "command: more than 254 arguments")?;
        WolfError::require(
            self.string_args.len() <= 0xFF,
            "command: more than 255 string arguments",
        )?;
        WolfError::require(
            matches!(self.terminator, TERMINATOR | ROUTE_TERMINATOR),
            "command: terminator",
        )?;

        let needs_route = self.terminator == ROUTE_TERMINATOR || self.kind.code() == CommandKind::Move.code();
        WolfError::require(
            self.move_route.is_some() == needs_route,
            "command: a movement route goes with terminator 1 or a Move, and only with them",
        )?;
        if let Some(route) = &self.move_route {
            WolfError::require(route.unknown.len() == 5, "movement route: `unknown` is not 5 bytes")?;
            route.route.iter().try_for_each(RouteCommand::validate)?;
        }

        WolfError::require(
            self.v35_unknown.len() <= if v35 { 0xFF } else { 0 },
            "command: `v35_unknown` is for Wolf 3.5 files, and at most 255 bytes",
        )
    }

    /// Write one command back.
    ///
    /// `v35` must match what [`Command::parse`] was given: the trailing blob is written only for
    /// a Wolf 3.5 file, and nothing in the command itself says whether it belongs there.
    pub fn dump(&self, sink: &mut Sink, v35: bool) {
        // The stored count includes the command code itself.
        sink.u8(self.args.len() as u8 + 1);
        sink.u32(self.kind.code());
        for arg in &self.args {
            sink.u32(*arg);
        }

        sink.u8(self.indent);

        sink.u8(self.string_args.len() as u8);
        for text in &self.string_args {
            sink.write_str(text);
        }

        sink.u8(self.terminator);

        if let Some(route) = &self.move_route {
            sink.bytes(&route.unknown);
            sink.u8(route.flags);
            sink.u32(route.route.len() as u32);
            for step in &route.route {
                step.dump(sink);
            }
        }

        if v35 {
            sink.u8(self.v35_unknown.len() as u8);
            sink.bytes(&self.v35_unknown);
        }
    }

    /// The string arguments a translator would care about.
    ///
    /// Which arguments hold displayed text depends on the command; this is Wolf's own table for
    /// it, and an empty result means the command shows no text.
    #[must_use]
    pub fn displayed_text(&self) -> Vec<&[u8]> {
        match self.kind {
            CommandKind::Message | CommandKind::SetString | CommandKind::Database => {
                self.string_args.first().map(Bytes::as_slice).into_iter().collect()
            }
            CommandKind::Choices | CommandKind::StringCondition => {
                self.string_args.iter().map(Bytes::as_slice).collect()
            }
            // A picture only carries text when its type field says it is a text picture.
            CommandKind::Picture if self.picture_kind() == Some(PictureKind::Text) => {
                self.string_args.first().map(Bytes::as_slice).into_iter().collect()
            }
            CommandKind::CommonEventByName => {
                let end = self.string_args.len().min(4);
                let start = 1.min(end);
                self.string_args[start..end].iter().map(Bytes::as_slice).collect()
            }
            _ => Vec::new(),
        }
    }

    /// [`Command::displayed_text`], to edit the strings in place.
    pub fn displayed_text_mut(&mut self) -> &mut [Bytes<'a>] {
        let range = match self.kind {
            CommandKind::Message | CommandKind::SetString | CommandKind::Database => 0..self.string_args.len().min(1),
            CommandKind::Choices | CommandKind::StringCondition => 0..self.string_args.len(),
            CommandKind::Picture if self.picture_kind() == Some(PictureKind::Text) => 0..self.string_args.len().min(1),
            CommandKind::CommonEventByName => {
                let end = self.string_args.len().min(4);
                1.min(end)..end
            }
            _ => 0..0,
        };
        self.string_args.get_mut(range).unwrap_or_default()
    }

    /// What kind of picture a [`CommandKind::Picture`] command draws.
    ///
    /// `None` for any other command.
    #[must_use]
    pub fn picture_kind(&self) -> Option<PictureKind> {
        if self.kind != CommandKind::Picture {
            return None;
        }
        Some(PictureKind::from_bits((self.args.first()? >> 4) & 0x07))
    }
}

/// What a picture command draws.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PictureKind {
    /// A file named directly.
    File,
    /// A file named by a string variable.
    FileString,
    /// Rendered text.
    Text,
    /// A window graphic named directly.
    WindowFile,
    /// A window graphic named by a string variable.
    WindowString,
    /// Anything else.
    Other(u32),
}

impl PictureKind {
    /// Decode the three-bit type field.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        match bits {
            0 => Self::File,
            1 => Self::FileString,
            2 => Self::Text,
            3 => Self::WindowFile,
            4 => Self::WindowString,
            other => Self::Other(other),
        }
    }
}

/// Which Wolf Pro feature a [`CommandKind::ProFeature`] command invokes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[non_exhaustive]
pub enum ProFeatureKind {
    /// Take a JPEG screenshot.
    ScreenshotJpg,
    /// Create a folder.
    CreateFolder,
    /// Copy a file.
    FileCopy,
    /// Delete a file.
    FileDelete,
    /// Take a PNG screenshot.
    ScreenshotPng,
    /// Pause for a while.
    StopProcessing,
    /// Restart the game.
    GameRestart,
    /// Set the key `.wolfx` files in a folder are encrypted with.
    SetWolfxKey,
    /// Clear it again.
    UnsetWolfxKey,
    /// Vibrate the gamepad.
    VibrateGamepad,
    /// Anything else.
    Other(u32),
}

impl ProFeatureKind {
    /// Decode the feature id.
    #[must_use]
    pub const fn from_id(id: u32) -> Self {
        match id {
            0 => Self::ScreenshotJpg,
            1 => Self::CreateFolder,
            2 => Self::FileCopy,
            3 => Self::FileDelete,
            4 => Self::ScreenshotPng,
            5 => Self::StopProcessing,
            6 => Self::GameRestart,
            7 => Self::SetWolfxKey,
            8 => Self::UnsetWolfxKey,
            9 => Self::VibrateGamepad,
            other => Self::Other(other),
        }
    }
}

/// Accessors for the handful of commands whose arguments have known meaning.
///
/// These are what [`Dictionary::harvest`](crate::wolfx::Dictionary::harvest) reads to build a `.wolfx` dictionary.
impl Command<'_> {
    /// For a [`CommandKind::SetString`], which string variable it assigns.
    ///
    /// Ids in the 3,000,000 range are a different addressing mode for the same variable, so they
    /// are folded back down.
    #[must_use]
    pub fn set_string_id(&self) -> Option<u32> {
        if self.kind != CommandKind::SetString {
            return None;
        }
        let id = *self.args.first()?;
        Some(if (3_000_000..4_000_000).contains(&id) {
            id % 1_000_000
        } else {
            id
        })
    }

    /// For a [`CommandKind::SetString`], the value it assigns.
    #[must_use]
    pub fn set_string_value(&self) -> Option<&[u8]> {
        if self.kind != CommandKind::SetString {
            return None;
        }
        self.string_args.first().map(Bytes::as_slice)
    }

    /// For a [`CommandKind::SetVariable`], which numeric variable it assigns.
    ///
    /// As with strings, the 2,000,000 range is the same variable addressed differently.
    #[must_use]
    pub fn set_variable_id(&self) -> Option<u32> {
        if self.kind != CommandKind::SetVariable {
            return None;
        }
        let id = *self.args.first()?;
        Some(if (2_000_000..3_000_000).contains(&id) {
            id - 2_000_000
        } else {
            id
        })
    }

    /// For a [`CommandKind::SetVariable`], the value it assigns.
    ///
    /// Only the literal operand: Wolf can also compute a value from two others, and this does not
    /// evaluate that - which is a limitation UberWolf shares.
    #[must_use]
    pub fn set_variable_value(&self) -> Option<u32> {
        if self.kind != CommandKind::SetVariable {
            return None;
        }
        self.args.get(1).copied()
    }

    /// For a [`CommandKind::ProFeature`], which feature it invokes.
    #[must_use]
    pub fn pro_feature_kind(&self) -> Option<ProFeatureKind> {
        if self.kind != CommandKind::ProFeature {
            return None;
        }
        Some(ProFeatureKind::from_id(*self.args.first()?))
    }

    /// For a `SetWolfxKey` command, the folder it applies to and the key it sets.
    #[must_use]
    pub fn wolfx_key(&self) -> Option<(&[u8], &[u8])> {
        if self.pro_feature_kind() != Some(ProFeatureKind::SetWolfxKey) {
            return None;
        }
        Some((
            self.string_args.first().map(Bytes::as_slice).unwrap_or_default(),
            self.string_args.get(1).map(Bytes::as_slice).unwrap_or_default(),
        ))
    }
}

/// Everything the [`Command`] helpers know about one command, and where it was found.
///
/// It serialises with `snake_case` field names, or `camelCase` ones when [`CommandInfo::camel_case`]
/// is set - the C and JavaScript bindings each spell them their own way.
#[cfg(feature = "serde")]
#[derive(Clone, Debug)]
pub struct CommandInfo<'a> {
    command: &'a Command<'a>,
    /// The event's id: a map event's, or a common event's.
    pub event: u32,
    /// The page's index within a map event; `None` for a common event.
    pub page: Option<usize>,
    /// The command's index within its page or common event.
    pub index: usize,
    /// Whether to serialise with `camelCase` field names.
    pub camel_case: bool,
}

#[cfg(feature = "serde")]
impl<'a> CommandInfo<'a> {
    /// Describe `commands`, in order, as those of one page or common event.
    pub fn list(
        commands: &'a [Command<'a>],
        event: u32,
        page: Option<usize>,
        camel_case: bool,
    ) -> impl Iterator<Item = Self> {
        commands.iter().enumerate().map(move |(index, command)| Self {
            command,
            event,
            page,
            index,
            camel_case,
        })
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for CommandInfo<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;

        #[derive(serde::Serialize)]
        struct SetString<'a> {
            id: u32,
            value: Bytes<'a>,
        }

        #[derive(serde::Serialize)]
        struct SetVariable {
            id: u32,
            value: u32,
        }

        #[derive(serde::Serialize)]
        struct WolfxKey<'a> {
            folder: Bytes<'a>,
            key: Bytes<'a>,
        }

        let command = self.command;
        let name = |snake: &'static str, camel: &'static str| if self.camel_case { camel } else { snake };

        let mut out = serializer.serialize_struct("CommandInfo", 12)?;
        out.serialize_field("event", &self.event)?;
        out.serialize_field("page", &self.page)?;
        out.serialize_field("command", &self.index)?;
        out.serialize_field("kind", command.kind.name())?;
        out.serialize_field("code", &command.kind.code())?;
        out.serialize_field("indent", &command.indent)?;
        out.serialize_field(
            name("displayed_text", "displayedText"),
            &command
                .displayed_text()
                .into_iter()
                .map(Bytes::from)
                .collect::<Vec<_>>(),
        )?;
        out.serialize_field(
            name("set_string", "setString"),
            &command
                .set_string_id()
                .zip(command.set_string_value())
                .map(|(id, value)| SetString {
                    id,
                    value: value.into(),
                }),
        )?;
        out.serialize_field(
            name("set_variable", "setVariable"),
            &command
                .set_variable_id()
                .zip(command.set_variable_value())
                .map(|(id, value)| SetVariable { id, value }),
        )?;
        out.serialize_field(
            name("picture_kind", "pictureKind"),
            &command.picture_kind().map(|kind| alloc::format!("{kind:?}")),
        )?;
        out.serialize_field(
            name("pro_feature", "proFeature"),
            &command.pro_feature_kind().map(|kind| alloc::format!("{kind:?}")),
        )?;
        out.serialize_field(
            name("wolfx_key", "wolfxKey"),
            &command.wolfx_key().map(|(folder, key)| WolfxKey {
                folder: folder.into(),
                key: key.into(),
            }),
        )?;
        out.end()
    }
}

/// Serialise a command kind as its code and its name, so output stays both exact and readable.
#[cfg(feature = "serde")]
impl serde::Serialize for CommandKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut out = serializer.serialize_struct("CommandKind", 2)?;
        out.serialize_field("code", &self.code())?;
        out.serialize_field("name", self.name())?;
        out.end()
    }
}

/// Read a command kind back from what its `Serialize` wrote.
///
/// Only `code` is used - `name` is there for whoever reads the output, and a kind is entirely
/// determined by its number. A bare number is accepted too, so hand-written input stays easy.
#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CommandKind {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use core::fmt;
        use serde::de::{MapAccess, Visitor};

        struct KindVisitor;

        impl<'de> Visitor<'de> for KindVisitor {
            type Value = CommandKind;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a command code, or a map holding one under \"code\"")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<CommandKind, E> {
                u32::try_from(value)
                    .map(CommandKind::from_code)
                    .map_err(|_| E::custom("command code out of range"))
            }

            // Some formats hand every integer over as signed, `serde-wasm-bindgen` among them.
            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<CommandKind, E> {
                u64::try_from(value)
                    .map_err(|_| E::custom("command code out of range"))
                    .and_then(|value| self.visit_u64(value))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<CommandKind, A::Error> {
                use serde::de::{Error, IgnoredAny};

                let mut code = None;
                while let Some(key) = map.next_key::<alloc::string::String>()? {
                    if key == "code" {
                        code = Some(map.next_value::<u32>()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }

                code.map(CommandKind::from_code)
                    .ok_or_else(|| A::Error::missing_field("code"))
            }
        }

        deserializer.deserialize_any(KindVisitor)
    }
}

/// Serialise a picture kind as its name, or its raw bits when it has none.
#[cfg(feature = "serde")]
impl serde::Serialize for PictureKind {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::File => serializer.serialize_str("File"),
            Self::FileString => serializer.serialize_str("FileString"),
            Self::Text => serializer.serialize_str("Text"),
            Self::WindowFile => serializer.serialize_str("WindowFile"),
            Self::WindowString => serializer.serialize_str("WindowString"),
            Self::Other(bits) => serializer.serialize_u32(*bits),
        }
    }
}
