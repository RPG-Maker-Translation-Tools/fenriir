//! Data files: decoding them, turning them into JSON and back, and putting the encryption and
//! compression back on.

#![allow(
    clippy::option_option,
    reason = "The outer option signals invalid input; the inner option is an omitted key."
)]
#![allow(
    clippy::redundant_pub_crate,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
#![allow(
    clippy::too_long_first_doc_paragraph,
    reason = "Keep the existing explicit API and format-oriented organization."
)]
use crate::{
    buffer::{FenriirBuffer, fail, fail_with, input, lend, succeed},
    error::{FenriirError, describe},
};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::{ffi::c_char, ptr};
use fenriir_core::rpg::{
    coder::{Cursor, Decoded, FileType as CoderFileType, Step},
    command::{CommandInfo, CommandKind},
    common_events::{self, CommonEvents},
    database::{self, Database},
    encoder::DataFile,
    game_dat::{self, GameDat},
    map::{self, Map},
};
use serde::Serialize;

/// Which kind of Wolf data file is being handled.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirFileType {
    GameDat = 0,
    CommonEvent = 1,
    Database = 2,
    Project = 3,
    Map = 4,
    TilesetData = 5,
}

impl From<CoderFileType> for FenriirFileType {
    fn from(file_type: CoderFileType) -> Self {
        match file_type {
            CoderFileType::GameDat => Self::GameDat,
            CoderFileType::CommonEvent => Self::CommonEvent,
            CoderFileType::DataBase => Self::Database,
            CoderFileType::Project => Self::Project,
            CoderFileType::Map => Self::Map,
            CoderFileType::TileSetData => Self::TilesetData,
        }
    }
}

/// Read a project key passed from C: -1 for none, otherwise what fits in 16 bits. Anything else is
/// an error, not a key that is quietly dropped.
fn proj_key_arg(value: i32, error: *mut FenriirError) -> Option<Option<u16>> {
    match value {
        -1 => Some(None),
        0..=0xFFFF => Some(u16::try_from(value).ok()),
        _ => fail(error, FenriirError::InvalidArgument, None),
    }
}

/// Read a file type passed from C, which may be any integer.
pub(crate) const fn file_type_from(value: i32) -> Option<CoderFileType> {
    match value {
        0 => Some(CoderFileType::GameDat),
        1 => Some(CoderFileType::CommonEvent),
        2 => Some(CoderFileType::DataBase),
        3 => Some(CoderFileType::Project),
        4 => Some(CoderFileType::Map),
        5 => Some(CoderFileType::TileSetData),
        _ => None,
    }
}

/// Bit for the `flags` of [`fenriir_from_json`] and [`fenriir_database_from_json`]: the file's
/// magic was consumed by decryption, so a writer must not put it back. Take it from
/// [`fenriir_decoded_was_encrypted`].
pub const FENRIIR_DUMP_WAS_ENCRYPTED: u32 = 1;
/// Bit for the same `flags`: strip the Wolf 3.5 Pro protection layer from descriptions
/// (common events, databases) before writing. `Game.dat`'s size fields are always brought up to
/// date.
pub const FENRIIR_DUMP_FIX_PRO35: u32 = 2;

/// What failed and how to say so.
pub(crate) struct Failure {
    code: FenriirError,
    message: String,
}

impl Failure {
    pub(crate) const fn new(code: FenriirError, message: String) -> Self {
        Self { code, message }
    }

    fn wolf(err: &fenriir_core::error::WolfError) -> Self {
        Self::new(FenriirError::from(err), describe(err))
    }

    fn json(err: &serde_json::Error) -> Self {
        Self::new(FenriirError::Json, describe(err))
    }

    pub(crate) fn out_of_range(what: &str) -> Self {
        Self::new(FenriirError::OutOfRange, String::from(what))
    }
}

/// Hand a result to the caller.
pub(crate) fn finish(out: *mut FenriirError, result: Result<Vec<u8>, Failure>) -> FenriirBuffer {
    match result {
        Ok(bytes) => {
            succeed(out);
            FenriirBuffer::from_vec(bytes)
        }
        Err(failure) => fail_with(out, failure.code, &failure.message, FenriirBuffer::empty()),
    }
}

// ---------------------------------------------------------------------------- decoded files

/// A data file with its encryption and compression undone, and everything needed to put them back.
///
/// Owns its bytes, so nothing here borrows from the caller's input. Free it with
/// [`fenriir_decoded_free`].
pub struct FenriirDecoded {
    inner: Decoded<'static>,
}

impl FenriirDecoded {
    #[cfg(feature = "std")]
    pub(crate) const fn from_coder(inner: Decoded<'static>) -> Self {
        Self { inner }
    }

    pub(crate) fn load(
        bytes: &[u8],
        file_type: CoderFileType,
        proj_key: Option<u16>,
    ) -> Result<Self, fenriir_core::error::WolfError> {
        Ok(Self {
            inner: Decoded::load(bytes, file_type, proj_key)?.into_owned(),
        })
    }

    pub(crate) fn boxed(self) -> *mut Self {
        Box::into_raw(Box::new(self))
    }

    pub(crate) const fn file_type(&self) -> CoderFileType {
        self.inner.file_type()
    }

    #[cfg(feature = "std")]
    pub(crate) const fn proj_key(&self) -> Option<u16> {
        self.inner.proj_key()
    }

    pub(crate) fn cursor(&self) -> Cursor<'_> {
        self.inner.cursor()
    }

    fn encode(&self, payload: Option<&[u8]>) -> Result<Vec<u8>, fenriir_core::error::WolfError> {
        if let Some(payload) = payload {
            self.inner.check_payload(payload)?;
        }
        DataFile::new(
            payload.unwrap_or_else(|| self.inner.bytes()).to_vec(),
            self.inner.encoding().clone(),
        )
        .with_prefix(self.inner.prefix().to_vec())
        .finish()
    }
}

/// Decode a data file: undo its encryption and compression, and remember how, without parsing it.
///
/// `proj_key` is only used for [`FenriirFileType::Project`], which cannot be decoded without the
/// key from its paired `.dat` - pass [`fenriir_decoded_proj_key`] of that `.dat`, or -1. Any other
/// value outside 0..=65535 is [`FenriirError::InvalidArgument`].
///
/// Returns null on failure.
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_load(
    bytes: *const u8,
    len: usize,
    file_type: i32,
    proj_key: i32,
    error: *mut FenriirError,
) -> *mut FenriirDecoded {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return ptr::null_mut();
    };
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, ptr::null_mut());
    };
    let Some(proj_key) = proj_key_arg(proj_key, error) else {
        return ptr::null_mut();
    };

    match FenriirDecoded::load(input, file_type, proj_key) {
        Ok(decoded) => {
            succeed(error);
            decoded.boxed()
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, ptr::null_mut()),
    }
}

/// Free a decoded file. Null is accepted and ignored.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_free(decoded: *mut FenriirDecoded) {
    if !decoded.is_null() {
        // SAFETY: the caller promises this came from a function that returns a
        // `FenriirDecoded*` and has not been freed.
        drop(unsafe { Box::from_raw(decoded) });
    }
}

/// The decoded bytes, borrowed from the handle. Null for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_payload(decoded: *const FenriirDecoded, out_len: *mut usize) -> *const u8 {
    // SAFETY: the caller promises a valid pointer or null, which `as_ref` handles.
    unsafe { decoded.as_ref() }.map_or(ptr::null(), |decoded| lend(decoded.inner.bytes(), out_len))
}

/// The bytes that sat in front of the payload after decoding - a leading zero, a Wolf 3.1 key
/// block, a Wolf 3.3 header - borrowed from the handle. Often empty.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_prefix(decoded: *const FenriirDecoded, out_len: *mut usize) -> *const u8 {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }.map_or(ptr::null(), |decoded| lend(decoded.inner.prefix(), out_len))
}

/// Which kind of file this is, or -1 for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_file_type(decoded: *const FenriirDecoded) -> i32 {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }.map_or(-1, |decoded| FenriirFileType::from(decoded.file_type()) as i32)
}

/// Whether the file's text is UTF-8 rather than Shift-JIS. False for a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_is_utf8(decoded: *const FenriirDecoded) -> bool {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }.is_some_and(|decoded| decoded.inner.is_utf8())
}

/// Whether a decryption step ran, which is what makes a writer leave the magic out: pass
/// [`FENRIIR_DUMP_WAS_ENCRYPTED`] to [`fenriir_from_json`] when this is true. False for a null
/// handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_was_encrypted(decoded: *const FenriirDecoded) -> bool {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }.is_some_and(|decoded| decoded.inner.was_encrypted())
}

/// The key this file's paired `.project` needs, or -1 when it carries none or the handle is null.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_proj_key(decoded: *const FenriirDecoded) -> i32 {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }
        .and_then(|decoded| decoded.inner.proj_key())
        .map_or(-1, i32::from)
}

/// A layer decoding peeled off.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenriirStepKind {
    /// A `.project`'s XOR against the MSVC `rand()` stream.
    ProjectXor = 0,
    /// Wolf 2.x: a crypt header and three `rand()`-keyed XOR passes.
    Wolf2 = 1,
    /// Wolf 3.3: MT19937 plus AES-128-CTR.
    Wolf33 = 2,
    /// Wolf 3.5: xorshift32 plus a SHA-512-keyed AES.
    Wolf35 = 3,
    /// An LZ4 block.
    Lz4 = 4,
}

/// How many layers decoding undid. Zero for a plain file or a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_step_count(decoded: *const FenriirDecoded) -> usize {
    // SAFETY: as `fenriir_decoded_payload`.
    unsafe { decoded.as_ref() }.map_or(0, |decoded| decoded.inner.encoding().steps().len())
}

/// The kind of layer number `index`, outermost first - the order decoding undid them. -1 for a bad
/// index or a null handle.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_step_kind(decoded: *const FenriirDecoded, index: usize) -> i32 {
    // SAFETY: as `fenriir_decoded_payload`.
    let Some(step) = (unsafe { decoded.as_ref() }).and_then(|decoded| decoded.inner.encoding().steps().get(index))
    else {
        return -1;
    };

    (match step {
        Step::ProjectXor { .. } => FenriirStepKind::ProjectXor,
        Step::V2_0 { .. } => FenriirStepKind::Wolf2,
        Step::V3_3 { .. } => FenriirStepKind::Wolf33,
        Step::V3_5 { .. } => FenriirStepKind::Wolf35,
        Step::Lz4 { .. } => FenriirStepKind::Lz4,
    }) as i32
}

/// Put every layer back on and return the bytes to write to disk.
///
/// With a null `payload` the decoded bytes go back unchanged, which reproduces exactly the file
/// that was loaded. Pass edited bytes (for example from [`fenriir_from_json`]) to get the edited
/// file in its original encryption and compression. Bytes that open with the magic of a file whose
/// magic decryption consumed are refused with [`FenriirError::InvalidArgument`]: they were dumped
/// without [`FENRIIR_DUMP_WAS_ENCRYPTED`].
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_encode(
    decoded: *const FenriirDecoded,
    payload: *const u8,
    payload_len: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_decoded_payload`.
    let Some(decoded) = (unsafe { decoded.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    let payload = if payload.is_null() {
        if payload_len != 0 {
            return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
        }
        None
    } else {
        // SAFETY: the caller promises `payload` is valid for `payload_len` bytes.
        Some(unsafe { core::slice::from_raw_parts(payload, payload_len) })
    };

    finish(error, decoded.encode(payload).map_err(|err| Failure::wolf(&err)))
}

// ---------------------------------------------------------------------------------- stateless

/// Undo a data file's own encryption and compression, without keeping any state.
///
/// `proj_key` is only used for [`FenriirFileType::Project`] - pass what [`fenriir_project_key`]
/// returned for its `.dat`, or -1.
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decode(
    bytes: *const u8,
    len: usize,
    file_type: i32,
    proj_key: i32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };
    let Some(proj_key) = proj_key_arg(proj_key, error) else {
        return FenriirBuffer::empty();
    };

    finish(
        error,
        FenriirDecoded::load(input, file_type, proj_key)
            .map(|decoded| decoded.inner.bytes().to_vec())
            .map_err(|err| Failure::wolf(&err)),
    )
}

/// The key a database's `.project` half needs, read out of its `.dat`.
///
/// Returns -1 when the file carries none, and on failure.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_project_key(dat: *const u8, len: usize, error: *mut FenriirError) -> i32 {
    let Some(input) = (unsafe { input(dat, len, error) }) else {
        return -1;
    };

    match FenriirDecoded::load(input, CoderFileType::DataBase, None) {
        Ok(decoded) => {
            succeed(error);
            decoded.inner.proj_key().map_or(-1, i32::from)
        }
        Err(err) => fail_with(error, FenriirError::from(&err), &err, -1),
    }
}

// ------------------------------------------------------------------------------------- JSON

fn to_json<T: Serialize>(value: &T) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(value).map_err(|err| Failure::json(&err))
}

/// Parse a decoded file into its model and serialise that.
pub(crate) fn model_json(decoded: &FenriirDecoded) -> Result<Vec<u8>, Failure> {
    let mut cursor = decoded.cursor();
    match decoded.file_type() {
        CoderFileType::Map => to_json(&Map::parse(&mut cursor).map_err(|err| Failure::wolf(&err))?),
        CoderFileType::CommonEvent => to_json(&CommonEvents::parse(&mut cursor).map_err(|err| Failure::wolf(&err))?),
        CoderFileType::GameDat => {
            to_json(&GameDat::parse(&mut cursor, decoded.inner.was_encrypted()).map_err(|err| Failure::wolf(&err))?)
        }
        CoderFileType::DataBase | CoderFileType::Project | CoderFileType::TileSetData => Err(Failure::out_of_range(
            "a database needs both halves (fenriir_database_to_json), and a tileset has no parser",
        )),
    }
}

/// Parse a database's two decoded halves into one JSON document.
pub(crate) fn database_json(dat: &FenriirDecoded, project: &FenriirDecoded) -> Result<Vec<u8>, Failure> {
    let database = Database::parse(&mut dat.cursor(), &mut project.cursor(), dat.inner.was_encrypted())
        .map_err(|err| Failure::wolf(&err))?;
    to_json(&database)
}

/// Turn a decoded file into JSON.
///
/// A database needs both halves and has [`fenriir_database_decoded_to_json`] instead; it and a
/// tileset are rejected here with [`FenriirError::OutOfRange`]. Free the result with
/// `fenriir_buffer_free`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_decoded_to_json(
    decoded: *const FenriirDecoded,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_decoded_payload`.
    let Some(decoded) = (unsafe { decoded.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    finish(error, model_json(decoded))
}

/// Turn a database's two decoded halves into one JSON document. Free the result with
/// `fenriir_buffer_free`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_database_decoded_to_json(
    dat: *const FenriirDecoded,
    project: *const FenriirDecoded,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_decoded_payload`.
    let (Some(dat), Some(project)) = (unsafe { dat.as_ref() }, unsafe { project.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };
    finish(error, database_json(dat, project))
}

/// Turn one data file into JSON, straight from the bytes the archive held.
///
/// Decoding happens inside. Everything else is as [`fenriir_decoded_to_json`]. Free the result
/// with `fenriir_buffer_free`.
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_to_json(
    bytes: *const u8,
    len: usize,
    file_type: i32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(bytes, len, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };

    let result = FenriirDecoded::load(input, file_type, None)
        .map_err(|err| Failure::wolf(&err))
        .and_then(|decoded| model_json(&decoded));
    finish(error, result)
}

/// Turn a database's two halves into one JSON document, straight from the bytes the archive held.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_database_to_json(
    dat: *const u8,
    dat_len: usize,
    project: *const u8,
    project_len: usize,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let (Some(dat), Some(project)) = (unsafe { input(dat, dat_len, error) }, unsafe {
        input(project, project_len, error)
    }) else {
        return FenriirBuffer::empty();
    };

    let result = FenriirDecoded::load(dat, CoderFileType::DataBase, None)
        .map_err(|err| Failure::wolf(&err))
        .and_then(|dat| {
            let project = FenriirDecoded::load(project, CoderFileType::Project, dat.inner.proj_key())
                .map_err(|err| Failure::wolf(&err))?;
            database_json(&dat, &project)
        });
    finish(error, result)
}

fn parse_json<'a, T: serde::Deserialize<'a>>(json: &'a [u8]) -> Result<T, Failure> {
    serde_json::from_slice(json).map_err(|err| Failure::json(&err))
}

/// Write a data file back out from its JSON, as the decoded binary bytes (never text).
///
/// Neither the encryption nor the Wolf 3.5 LZ4 layer is re-applied, so this is what
/// [`fenriir_decoded_payload`] held - hand it to [`fenriir_decoded_encode`] to get what goes on
/// disk. `flags` is [`FENRIIR_DUMP_WAS_ENCRYPTED`] (ignored for a map) and
/// [`FENRIIR_DUMP_FIX_PRO35`]. Databases are written by [`fenriir_database_from_json`].
///
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_from_json(
    json: *const u8,
    len: usize,
    file_type: i32,
    flags: u32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(json, len, error) }) else {
        return FenriirBuffer::empty();
    };
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };

    let was_encrypted = flags & FENRIIR_DUMP_WAS_ENCRYPTED != 0;
    let fix = flags & FENRIIR_DUMP_FIX_PRO35 != 0;

    let written = match file_type {
        CoderFileType::Map => parse_json::<Map<'_>>(input).and_then(|map| {
            map.validate().map_err(|err| Failure::wolf(&err))?;
            Ok(map.dump())
        }),
        CoderFileType::CommonEvent => parse_json::<CommonEvents<'_>>(input).and_then(|mut events| {
            events.validate().map_err(|err| Failure::wolf(&err))?;
            if fix {
                events.fix_pro35_descriptions();
            }
            Ok(events.dump())
        }),
        CoderFileType::GameDat => parse_json::<GameDat<'_>>(input).and_then(|mut game_dat| {
            game_dat.validate().map_err(|err| Failure::wolf(&err))?;
            game_dat.fix_up(was_encrypted);
            Ok(game_dat.dump(was_encrypted))
        }),
        CoderFileType::DataBase | CoderFileType::Project | CoderFileType::TileSetData => Err(Failure::out_of_range(
            "a database is written by fenriir_database_from_json, and a tileset has no writer",
        )),
    };
    finish(error, written)
}

/// Write one half of a database back out from the JSON [`fenriir_database_to_json`] produced.
///
/// `want_project` picks the schema (`.project`) over the values (`.dat`). `flags` is as for
/// [`fenriir_from_json`].
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_database_from_json(
    json: *const u8,
    len: usize,
    want_project: bool,
    flags: u32,
    error: *mut FenriirError,
) -> FenriirBuffer {
    let Some(input) = (unsafe { input(json, len, error) }) else {
        return FenriirBuffer::empty();
    };

    let written = parse_json::<Database<'_>>(input).and_then(|mut database| {
        database.validate().map_err(|err| Failure::wolf(&err))?;
        if flags & FENRIIR_DUMP_FIX_PRO35 != 0 {
            database.fix_pro35_descriptions();
        }
        Ok(if want_project {
            database.dump_project()
        } else {
            database.dump_dat(flags & FENRIIR_DUMP_WAS_ENCRYPTED != 0)
        })
    });
    finish(error, written)
}

// ---------------------------------------------------------------------------------- commands

/// Describe every command in a map or a common-event file: where it is, what kind it is, the text
/// it displays, the variables and strings it sets, the picture or Wolf Pro feature it uses, and
/// the `.wolfx` key it sets - all of what the library's own command helpers know, as a JSON array
/// of objects. Text is serialised like everywhere else: a string when it is valid UTF-8, a list of
/// byte values when it is not.
///
/// Rejects other file types with [`FenriirError::OutOfRange`]. Free the result with
/// `fenriir_buffer_free`.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_commands_json(
    decoded: *const FenriirDecoded,
    error: *mut FenriirError,
) -> FenriirBuffer {
    // SAFETY: as `fenriir_decoded_payload`.
    let Some(decoded) = (unsafe { decoded.as_ref() }) else {
        return fail(error, FenriirError::NullArgument, FenriirBuffer::empty());
    };

    let mut cursor = decoded.cursor();
    let result = match decoded.file_type() {
        CoderFileType::Map => Map::parse(&mut cursor)
            .map_err(|err| Failure::wolf(&err))
            .and_then(|map| {
                let mut all = Vec::new();
                for event in &map.events {
                    for (page_index, page) in event.pages.iter().enumerate() {
                        all.extend(CommandInfo::list(&page.commands, event.id, Some(page_index), false));
                    }
                }
                to_json(&all)
            }),
        CoderFileType::CommonEvent => CommonEvents::parse(&mut cursor)
            .map_err(|err| Failure::wolf(&err))
            .and_then(|events| {
                let mut all = Vec::new();
                for event in &events.events {
                    all.extend(CommandInfo::list(&event.commands, event.id, None, false));
                }
                to_json(&all)
            }),
        _ => Err(Failure::out_of_range("only maps and common events carry commands")),
    };
    finish(error, result)
}

/// The name of a command kind, as UTF-8 (not NUL-terminated) with its length in `out_len`. Codes
/// the library does not know come back as `"Other"`. The pointer lives forever.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_command_kind_name(code: u32, out_len: *mut usize) -> *const u8 {
    lend(CommandKind::from_code(code).name().as_bytes(), out_len)
}

// ----------------------------------------------------------------------------------- magics

/// The magic a file type opens with, in its Shift-JIS or UTF-8 form. Rejects types without one
/// (a `.project`, a tileset) with [`FenriirError::OutOfRange`]. Free the result with
/// `fenriir_buffer_free`.
///
/// `file_type` is a `FenriirFileType` value, taken as an `int32_t` so that an unknown one is an
/// error rather than undefined behaviour.
///
/// # Safety
///
/// Every pointer argument must be valid for the access its type and any paired length imply, and a
/// handle must have come from its matching constructor and not yet been freed. `error`, when
/// non-null, must point to a writable `FenriirError`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fenriir_magic(file_type: i32, is_utf8: bool, error: *mut FenriirError) -> FenriirBuffer {
    let Some(file_type) = file_type_from(file_type) else {
        return fail(error, FenriirError::InvalidArgument, FenriirBuffer::empty());
    };

    let magic = match file_type {
        CoderFileType::Map => map::MAGIC,
        CoderFileType::CommonEvent => common_events::MAGIC,
        CoderFileType::DataBase => database::MAGIC,
        CoderFileType::GameDat => game_dat::MAGIC,
        CoderFileType::Project | CoderFileType::TileSetData => {
            return fail(error, FenriirError::OutOfRange, FenriirBuffer::empty());
        }
    };

    let mut bytes = magic.bytes.to_vec();
    if is_utf8 {
        bytes[magic.utf8_index] = 0x55;
    }
    succeed(error);
    FenriirBuffer::from_vec(bytes)
}

/// A NUL-terminated name for a file type, for logging. `"unknown"` for anything else.
#[unsafe(no_mangle)]
pub const extern "C" fn fenriir_file_type_name(file_type: i32) -> *const c_char {
    match file_type {
        0 => c"Game.dat",
        1 => c"CommonEvent.dat",
        2 => c"DataBase.dat",
        3 => c".project",
        4 => c"map",
        5 => c"TileSetData.dat",
        _ => c"unknown",
    }
    .as_ptr()
}
