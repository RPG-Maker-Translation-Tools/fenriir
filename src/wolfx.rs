//! Read `.wolfx` assets.
//!
//! Use [`decrypt`] if you know the key, string and integer. Otherwise call
//! [`Dictionary::harvest`] on common events and map pages, then reuse the dictionary with
//! [`crack`]. With `std`, `game::wolfx_dictionary` collects values for a whole game. This
//! example uses only common events.
//!
//! ```no_run
//! use fenriir::{rpg::{coder::{Decoded, FileType}, common_events::CommonEvents}, wolfx};
//!
//! let bytes = std::fs::read("CommonEvent.dat")?;
//! let file = Decoded::load(&bytes, FileType::CommonEvent, None)?;
//! let scripts = CommonEvents::parse(&mut file.cursor())?;
//! let mut dictionary = wolfx::Dictionary::new();
//! for event in &scripts.events {
//!     dictionary.harvest(&event.commands);
//! }
//!
//! let asset = std::fs::read("Title.png.wolfx")?;
//! let image = wolfx::crack(&asset, &dictionary, None)?;
//! std::fs::write("Title.png", image.payload())?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::{
    error::{WolfError, WolfxError},
    rpg::{
        coder::{Decoded, FileType},
        command::Command,
        common_events::CommonEvents,
        map::Map,
    },
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// The five bytes every `.wolfx` file starts with.
pub const MAGIC: [u8; 5] = *b"WOLFX";

/// Bytes of the blob derived from the decrypt key.
pub const STATIC_BLOB_SIZE: usize = 64;
/// Bytes of the keystream the file is XORed against.
pub const DECRYPT_BLOB_SIZE: usize = 256;

/// Header bytes copied through untouched.
const HEADER_SIZE: usize = 10;
/// Where the bulk XOR starts. Bytes 10..15 are decrypted separately, before the key is complete.
const BODY_START: usize = 15;

/// A magic-string index at or above this means the file uses no magic string.
const MAX_STRING_INDEX: u32 = 10_000;
/// A magic-int index at or above this means the file uses no magic int.
const MAX_INT_INDEX: u32 = 1_000_000;

/// 32-bit FNV-1a: each byte is xored in and then the hash multiplied, which is the order that
/// makes it FNV-1a rather than FNV-1. UberWolf, and so this crate, calls it `fnv1`.
#[must_use]
pub fn fnv1(data: &[u8]) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    for byte in data {
        hash = 0x0100_0193u32.wrapping_mul(hash ^ u32::from(*byte));
    }
    hash
}

/// Split a `u32` into its `N` low bytes, most significant first.
fn extract_bytes<const N: usize>(value: u32) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (value >> (8 * (N - 1 - i))) as u8;
    }
    out
}

/// Read `n` big-endian bytes starting at `start`.
fn combine_bytes(bytes: &[u8], start: usize, n: usize) -> u32 {
    let mut out = 0u32;
    for i in 0..n {
        out = (out << 8) | u32::from(bytes[start + i]);
    }
    out
}

/// Derive the 64-byte blob a decrypt key expands into.
///
/// Three stages: fold the key in one byte at a time with a running multiplier, diffuse the result
/// five times over, and then replace any zero with one - because the blob's first two bytes are
/// later used as an offset, and a zero there would be indistinguishable from an absent value.
#[must_use]
pub fn static_blob(key: &[u8]) -> [u8; STATIC_BLOB_SIZE] {
    let mut data = [0xAAu8; STATIC_BLOB_SIZE];
    let mut dynamic = 0xBEu8;

    for (i, byte) in key.iter().enumerate() {
        let index = i % STATIC_BLOB_SIZE;
        data[index] ^= byte;
        data[index] = data[index].wrapping_add(dynamic);
        data[index] = data[index].rotate_left(3);
        dynamic = byte ^ 0xB3u8.wrapping_mul(dynamic);
    }

    // The diffusion reads forward neighbours while writing in place, so it is order-dependent.
    for _ in 0..5 {
        for j in 0..STATIC_BLOB_SIZE {
            let prev = data[(j + 13) % STATIC_BLOB_SIZE];
            let mix = data[j] ^ data[(j + 7) % STATIC_BLOB_SIZE];
            data[j] = prev.wrapping_add(mix).rotate_right(7);
        }
    }

    for byte in &mut data {
        if *byte == 0 {
            *byte = 1;
        }
    }

    data
}

/// Expand a seed into the 256-byte keystream, folding the static blob into it first.
#[must_use]
pub fn decrypt_blob(mut seed: u32, static_blob: &[u8; STATIC_BLOB_SIZE]) -> [u8; DECRYPT_BLOB_SIZE] {
    for byte in static_blob {
        seed ^= u32::from(*byte);
    }

    let mut out = [0u8; DECRYPT_BLOB_SIZE];
    for byte in &mut out {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = seed as u8;
    }
    out
}

/// Where a file's real payload begins, given its key's static blob.
#[must_use]
pub const fn data_offset(static_blob: &[u8; STATIC_BLOB_SIZE]) -> usize {
    512 + static_blob[0] as usize + static_blob[1] as usize
}

/// Whether a decrypted payload matches the five check bytes stored in its header.
///
/// The five sample positions are computed in floating point - `(len - 1) * 0.25 * i` truncated -
/// which is not the same as integer arithmetic once the payload is large, so the float has to
/// stay.
#[must_use]
pub fn validate_checksum(payload: &[u8], checksum: &[u8; 5]) -> bool {
    !payload.is_empty() && samples_match(payload.len(), *checksum, |at| payload[at])
}

/// [`validate_checksum`] over a payload of `len` bytes, read one sample at a time. `len` must not
/// be zero.
#[allow(clippy::cast_precision_loss)]
fn samples_match(len: usize, checksum: [u8; 5], byte_at: impl Fn(usize) -> u8) -> bool {
    // The precision the cast can lose is the point: it is what the C++ does, and the sample
    // positions have to come out the same.
    let final_idx = (len - 1) as f64;
    (0..5u8).all(|i| {
        let at = (final_idx * 0.25 * f64::from(i)) as usize;
        at < len && byte_at(at) == checksum[usize::from(i)]
    })
}

/// A cracked file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Cracked {
    /// The whole decrypted buffer, header included.
    pub data: Vec<u8>,
    /// Where the real payload starts within it - what a tool would write out.
    pub data_offset: usize,
    /// The decrypt key that worked.
    pub key: Vec<u8>,
    /// The magic string that worked; empty when the file wanted none.
    pub magic_str: Vec<u8>,
    /// The magic int that worked; zero when the file wanted none.
    pub magic_int: u32,
}

impl Cracked {
    /// The payload alone, which is what a tool writes to disk.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.data[self.data_offset.min(self.data.len())..]
    }
}

/// The strings, integers and keys a game's scripts hand out.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Dictionary {
    /// Decrypt keys, from `SetWolfxKey` commands. The empty key is always worth trying.
    pub keys: BTreeSet<Vec<u8>>,
    /// Every value ever assigned to each string variable, by variable id.
    pub string_values: BTreeMap<u32, BTreeSet<Vec<u8>>>,
    /// Every value ever assigned to each integer variable, by variable id.
    pub int_values: BTreeMap<u32, BTreeSet<u32>>,
}

impl Dictionary {
    /// An empty dictionary that still tries the empty key, as UberWolf's default entry does.
    #[must_use]
    pub fn new() -> Self {
        let mut keys = BTreeSet::new();
        keys.insert(Vec::new());
        Self {
            keys,
            string_values: BTreeMap::new(),
            int_values: BTreeMap::new(),
        }
    }

    /// [`Self::harvest`] over every command of a decoded map or common-event file. Other kinds add nothing.
    ///
    /// # Errors
    ///
    /// Whatever [`Map::parse`] or [`CommonEvents::parse`] reports.
    pub fn harvest_decoded(&mut self, decoded: &Decoded<'_>) -> Result<(), WolfError> {
        let mut cursor = decoded.cursor();
        match decoded.file_type() {
            FileType::Map => {
                let map = Map::parse(&mut cursor)?;
                self.harvest(
                    map.events
                        .iter()
                        .flat_map(|event| &event.pages)
                        .flat_map(|page| &page.commands),
                );
            }
            FileType::CommonEvent => {
                let events = CommonEvents::parse(&mut cursor)?;
                self.harvest(events.events.iter().flat_map(|event| &event.commands));
            }
            _ => {}
        }
        Ok(())
    }

    /// Record every value `commands` assign to a string or numeric variable, and every `.wolfx` key
    /// they set.
    pub fn harvest<'a, I>(&mut self, commands: I)
    where
        I: IntoIterator<Item = &'a Command<'a>>,
    {
        for command in commands {
            if let (Some(id), Some(value)) = (command.set_string_id(), command.set_string_value()) {
                self.string_values.entry(id).or_default().insert(value.to_vec());
            }

            if let (Some(id), Some(value)) = (command.set_variable_id(), command.set_variable_value()) {
                self.int_values.entry(id).or_default().insert(value);
            }

            if let Some((_folder, key)) = command.wolfx_key() {
                self.keys.insert(key.to_vec());
            }
        }
    }
}

/// Decrypt a file with parameters already known.
///
/// This mirrors UberWolf's `decryptFull`, which differs from its cracking path in one place: when
/// the file wants no magic int, the int contribution is left at zero here, whereas
/// [`crack`] mixes it in regardless. The two disagree for such files, and this is the
/// behaviour of the "I already know the key" entry point.
///
/// # Errors
///
/// [`WolfxError::NotWolfx`] if the file has no `WOLFX` magic or is too short,
/// [`WolfxError::TooShort`] if the payload offset lies past its end, and
/// [`WolfxError::ChecksumMismatch`] if the parameters are wrong.
pub fn decrypt(enc: &[u8], key: &[u8], magic_str: &[u8], magic_int: u32) -> Result<Cracked, WolfxError> {
    let (head, blob0, offset) = begin(enc, key)?;

    let xor_bytes = [head[10], head[11]];
    let str_hash = fnv1(magic_str);
    let int_index = ((str_hash & 0xFFFF_0000) >> 8) ^ (str_hash & 0xFFFF) ^ combine_bytes(&head, 12, 3);

    // Unlike the cracking path, this leaves the int contribution out when none was asked for.
    let int_mod = if int_index < MAX_INT_INDEX {
        extract_bytes::<4>((magic_int << 13) ^ 73_244_475u32.wrapping_mul(magic_int))
    } else {
        [0; 4]
    };

    let data = finish(enc, &head, blob0, offset, xor_bytes, magic_str, int_index, int_mod)?;

    Ok(Cracked {
        data,
        data_offset: offset,
        key: key.to_vec(),
        magic_str: magic_str.to_vec(),
        magic_int,
    })
}

/// Everything up to and including decrypting bytes 10..15, which is where the file states what it
/// wants. Returns those first bytes, the keystream so far and the payload offset.
fn begin(enc: &[u8], key: &[u8]) -> Result<([u8; BODY_START], [u8; DECRYPT_BLOB_SIZE], usize), WolfxError> {
    if enc.len() < BODY_START || enc[..MAGIC.len()] != MAGIC {
        return Err(WolfxError::NotWolfx);
    }

    let static_blob = static_blob(key);
    let offset = data_offset(&static_blob);
    if offset >= enc.len() {
        return Err(WolfxError::TooShort);
    }

    let header_int = combine_bytes(enc, 5, 4);
    let blob = decrypt_blob(fnv1(&static_blob) ^ header_int, &static_blob);

    let mut head = [0; BODY_START];
    head.copy_from_slice(&enc[..BODY_START]);
    for (byte, key_byte) in head[HEADER_SIZE..].iter_mut().zip(blob) {
        *byte ^= key_byte;
    }

    Ok((head, blob, offset))
}

/// The second blob transform and the checksum check, then - only for parameters that pass it - the
/// bulk XOR.
#[allow(clippy::too_many_arguments)]
fn finish(
    enc: &[u8],
    head: &[u8; BODY_START],
    mut blob: [u8; DECRYPT_BLOB_SIZE],
    offset: usize,
    xor_bytes: [u8; 2],
    magic_str: &[u8],
    int_index: u32,
    int_mod: [u8; 4],
) -> Result<Vec<u8>, WolfxError> {
    let mod_val = extract_bytes::<3>(int_index);

    for (i, byte) in blob.iter_mut().enumerate() {
        let magic_char = if magic_str.is_empty() {
            0
        } else {
            magic_str[i % magic_str.len()]
        };
        *byte ^= xor_bytes[i % 2] ^ magic_char ^ int_mod[i & 3] ^ mod_val[i % 3];
    }

    // The keystream is indexed from position 10, not from the start of the body, so the first five
    // keystream bytes are the ones already spent on bytes 10..15.
    let plain = |at: usize| enc[at] ^ blob[(at - HEADER_SIZE) % DECRYPT_BLOB_SIZE];

    // `offset` is at least 512 and inside the file, so every position read here is in the body.
    let checksum: [u8; 5] = core::array::from_fn(|i| plain(BODY_START + i));
    if !samples_match(enc.len() - offset, checksum, |at| plain(offset + at)) {
        return Err(WolfxError::ChecksumMismatch);
    }

    let mut out = Vec::with_capacity(enc.len());
    out.extend_from_slice(head);

    // The same as `plain` over the whole body, a keystream period at a time so there is no
    // division per byte: the first run ends where the keystream wraps, every later one is a period.
    let mut rest = &enc[BODY_START..];
    let mut phase = BODY_START - HEADER_SIZE;
    while !rest.is_empty() {
        let (run, tail) = rest.split_at(rest.len().min(DECRYPT_BLOB_SIZE - phase));
        out.extend(run.iter().zip(&blob[phase..]).map(|(byte, key)| byte ^ key));
        rest = tail;
        phase = 0;
    }
    Ok(out)
}

/// Work out a file's parameters from a dictionary and decrypt it.
///
/// Every key in the dictionary is tried; for each, the file itself says which string and integer
/// variable it wants, and only the values recorded for those are tried. That is what keeps this
/// fast - it is a lookup, not a search.
///
/// `hint` is the result of a previous crack. Files in one game usually share their parameters, so
/// trying the last successful set first turns the second and later files into one attempt each.
///
/// # Errors
///
/// [`WolfxError::NotWolfx`] if this is not a `.wolfx` file at all, and [`WolfxError::NoKey`] when
/// nothing in the dictionary works.
pub fn crack(enc: &[u8], dictionary: &Dictionary, hint: Option<&Cracked>) -> Result<Cracked, WolfxError> {
    if enc.len() < BODY_START || enc[..MAGIC.len()] != MAGIC {
        return Err(WolfxError::NotWolfx);
    }

    if let Some(hint) = hint
        && let Ok(cracked) = try_key(enc, &hint.key, dictionary, Some(hint))
    {
        return Ok(cracked);
    }

    for key in &dictionary.keys {
        if let Ok(cracked) = try_key(enc, key, dictionary, None) {
            return Ok(cracked);
        }
    }

    Err(WolfxError::NoKey)
}

/// Try one decrypt key, resolving the string and int it asks for out of the dictionary.
fn try_key(enc: &[u8], key: &[u8], dictionary: &Dictionary, hint: Option<&Cracked>) -> Result<Cracked, WolfxError> {
    let (head, blob, offset) = begin(enc, key)?;

    let string_index = u32::from(u16::from_be_bytes([head[10], head[11]]));

    // A known-good magic string skips the lookup entirely.
    if let Some(hint) = hint {
        return try_magic_str(enc, key, &head, blob, offset, &hint.magic_str, dictionary, Some(hint));
    }

    if string_index < MAX_STRING_INDEX {
        let candidates = dictionary.string_values.get(&string_index).ok_or(WolfxError::NoKey)?;

        for candidate in candidates {
            if let Ok(cracked) = try_magic_str(enc, key, &head, blob, offset, candidate, dictionary, None) {
                return Ok(cracked);
            }
        }
        return Err(WolfxError::NoKey);
    }

    try_magic_str(enc, key, &head, blob, offset, &[], dictionary, None)
}

/// Try one magic string, resolving the integer it implies out of the dictionary.
#[allow(clippy::too_many_arguments)]
fn try_magic_str(
    enc: &[u8],
    key: &[u8],
    head: &[u8; BODY_START],
    blob: [u8; DECRYPT_BLOB_SIZE],
    offset: usize,
    magic_str: &[u8],
    dictionary: &Dictionary,
    hint: Option<&Cracked>,
) -> Result<Cracked, WolfxError> {
    let xor_bytes = [head[10], head[11]];
    let str_hash = fnv1(magic_str);
    let int_index = ((str_hash & 0xFFFF_0000) >> 8) ^ (str_hash & 0xFFFF) ^ combine_bytes(head, 12, 3);

    let attempt = |magic_int: u32| -> Result<Cracked, WolfxError> {
        // Unlike `decrypt`, the cracking path folds the int in even when none was asked for.
        let int_mod = extract_bytes::<4>((magic_int << 13) ^ 73_244_475u32.wrapping_mul(magic_int));
        let data = finish(enc, head, blob, offset, xor_bytes, magic_str, int_index, int_mod)?;

        Ok(Cracked {
            data,
            data_offset: offset,
            key: key.to_vec(),
            magic_str: magic_str.to_vec(),
            magic_int,
        })
    };

    if let Some(hint) = hint {
        return attempt(hint.magic_int);
    }

    if int_index < MAX_INT_INDEX {
        let candidates = dictionary.int_values.get(&int_index).ok_or(WolfxError::NoKey)?;
        for candidate in candidates {
            if let Ok(cracked) = attempt(*candidate) {
                return Ok(cracked);
            }
        }
        return Err(WolfxError::NoKey);
    }

    attempt(0)
}
