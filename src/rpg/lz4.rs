//! Compress a single LZ4 block with [`compress`]. [`compress_bound`] gives the
//! maximum output length. For a complete project file, use [`DataFile`](super::encoder::DataFile)
//! to restore compression and encryption together.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::rpg::lz4;
//!
//! let data = b"abcabcabcabcabcabc";
//! let block = lz4::compress(data);
//! assert!(block.len() <= lz4::compress_bound(data.len()));
//! ```

use alloc::vec::Vec;

/// The largest output `compress` can produce for `len` input bytes, or `0` on overflow.
///
/// Reference LZ4's `LZ4_compressBound`.
#[must_use]
pub const fn compress_bound(len: usize) -> usize {
    match len.checked_add(len / 255) {
        Some(n) => match n.checked_add(16) {
            Some(bound) => bound,
            None => 0,
        },
        None => 0,
    }
}

/// Compress `src` into an LZ4 block.
///
/// Byte-identical to reference `LZ4_compress_default` under the `lz4-exact` feature; valid but
/// differently-encoded LZ4 without it.
#[must_use]
pub fn compress(src: &[u8]) -> Vec<u8> {
    #[cfg(feature = "lz4-exact")]
    {
        reference::compress_reference(src)
    }
    #[cfg(not(feature = "lz4-exact"))]
    {
        lz4_flex::compress(src)
    }
}

#[cfg(feature = "lz4-exact")]
mod reference {
    use super::compress_bound;
    use alloc::{vec, vec::Vec};

    // The port. Names follow lz4.c so the two can be read side by side.

    /// Shortest match the format can encode.
    const MIN_MATCH: usize = 4;
    /// Bytes at the end that must be literals.
    const LAST_LITERALS: usize = 5;
    /// The last match must start at least this far from the end.
    const MF_LIMIT: usize = 12;
    /// Inputs shorter than this are stored as one literal run.
    const MIN_LENGTH: usize = MF_LIMIT + 1;
    /// Four-bit length fields saturate here and spill into extra bytes.
    const ML_MASK: usize = 15;
    /// Same, for the literal-length half of the token.
    const RUN_MASK: usize = 15;
    /// How fast the match search gives up over incompressible data.
    const SKIP_TRIGGER: usize = 6;
    /// The furthest back a match may reference.
    const DISTANCE_MAX: usize = 65535;
    /// Inputs below this use the 16-bit table; `(64 KB) + (MFLIMIT - 1)`.
    const LIMIT_64K: usize = (64 * 1024) + (MF_LIMIT - 1);
    /// `LZ4_HASHLOG`, i.e. `LZ4_MEMORY_USAGE - 2` at the default `LZ4_MEMORY_USAGE` of 14.
    const HASH_LOG: u32 = 12;

    /// Which hash the table is indexed by. Reference LZ4 picks this from the input size alone, for a
    /// single contiguous segment: `byU16` under 64 KB, `byU32` above.
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum TableType {
        U16,
        U32,
    }

    const fn read_u32(src: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([src[at], src[at + 1], src[at + 2], src[at + 3]])
    }

    /// `LZ4_hashPosition` for a 32-bit host, which is what Wolf is: both tables hash four bytes, the
    /// narrow one into twice the slots.
    const fn hash_position(src: &[u8], at: usize, table_type: TableType) -> usize {
        let hash_log = match table_type {
            TableType::U16 => HASH_LOG + 1,
            TableType::U32 => HASH_LOG,
        };
        (read_u32(src, at).wrapping_mul(2_654_435_761) >> (32 - hash_log)) as usize
    }

    /// Matching bytes at `a` and `b`, stopping before `limit`. `LZ4_count`.
    const fn count(src: &[u8], a: usize, b: usize, limit: usize) -> usize {
        let mut n = 0;
        while a + n < limit && src[a + n] == src[b + n] {
            n += 1;
        }
        n
    }

    /// Append a length that overflowed its 4-bit token field, as `n / 255` 255s then `n % 255`.
    fn write_length(out: &mut Vec<u8>, mut len: usize) {
        while len >= 255 {
            out.push(255);
            len -= 255;
        }
        out.push(len as u8);
    }

    /// A faithful port of `LZ4_compress_generic_validated` for the one configuration
    /// `LZ4_compress_default` reaches: acceleration 1, `notLimited` output, `noDict`, no dict issue,
    /// on a 32-bit little-endian host.
    #[allow(clippy::too_many_lines)]
    pub fn compress_reference(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(compress_bound(src.len()));

        // LZ4_compress_generic's empty-input special case, before the real compressor runs.
        if src.is_empty() {
            out.push(0);
            return out;
        }

        let table_type = if src.len() < LIMIT_64K {
            TableType::U16
        } else {
            TableType::U32
        };
        // Both tables are 16 KB: 8192 u16 entries, or 4096 u32 ones. Indices never exceed 0xFFFF here
        // (the last one stored is below `len - MF_LIMIT + 1`, and the U16 table is only used below
        // 64 KB), so one u32 array models both without truncation.
        let mut table = vec![
            0u32;
            match table_type {
                TableType::U16 => 1 << (HASH_LOG + 1),
                TableType::U32 => 1 << HASH_LOG,
            }
        ];

        let mut anchor = 0usize;

        // Everything below is guarded by `src.len() >= MIN_LENGTH`; shorter inputs fall straight
        // through to the trailing-literals block, as `goto _last_literals` does.
        if src.len() >= MIN_LENGTH {
            let mflimit_plus_one = src.len() - MF_LIMIT + 1;
            let matchlimit = src.len() - LAST_LITERALS;

            table[hash_position(src, 0, table_type)] = 0;
            let mut ip = 1usize;
            let mut forward_h = hash_position(src, ip, table_type);

            'main: loop {
                //  Find a match.
                let mut match_index;
                {
                    let mut forward_ip = ip;
                    let mut step = 1usize;
                    let mut search_match_nb = 1usize << SKIP_TRIGGER;

                    loop {
                        let h = forward_h;
                        // `current` is read before `ip` is advanced, and equals the new `ip`.
                        let current = forward_ip;
                        match_index = table[h] as usize;

                        ip = forward_ip;
                        forward_ip += step;
                        step = search_match_nb >> SKIP_TRIGGER;
                        search_match_nb += 1;

                        if forward_ip > mflimit_plus_one {
                            break 'main;
                        }

                        forward_h = hash_position(src, forward_ip, table_type);
                        table[h] = current as u32;

                        // The U16 table cannot express a distance beyond the window, so reference LZ4
                        // compiles this check out for it entirely.
                        if table_type != TableType::U16 && match_index + DISTANCE_MAX < current {
                            continue;
                        }

                        if read_u32(src, match_index) == read_u32(src, ip) {
                            break;
                        }
                    }
                }

                //  Catch up: walk both ends back over bytes that already matched.
                if match_index > 0 && src[ip - 1] == src[match_index - 1] {
                    loop {
                        ip -= 1;
                        match_index -= 1;
                        if !(ip > anchor && match_index > 0 && src[ip - 1] == src[match_index - 1]) {
                            break;
                        }
                    }
                }

                //  Encode literals.
                let mut token = out.len();
                {
                    let lit_length = ip - anchor;
                    out.push(0);

                    if lit_length >= RUN_MASK {
                        out[token] = (RUN_MASK << 4) as u8;
                        write_length(&mut out, lit_length - RUN_MASK);
                    } else {
                        out[token] = (lit_length << 4) as u8;
                    }

                    out.extend_from_slice(&src[anchor..ip]);
                }

                // `_next_match` in the C, reached both by falling in here and by the jump at the
                // bottom of the loop when the very next position also matches.
                loop {
                    //  Encode the offset.
                    let offset = ip - match_index;
                    out.push(offset as u8);
                    out.push((offset >> 8) as u8);

                    //  Encode the match length.
                    let match_code = count(src, ip + MIN_MATCH, match_index + MIN_MATCH, matchlimit);
                    ip += match_code + MIN_MATCH;

                    if match_code >= ML_MASK {
                        out[token] += ML_MASK as u8;
                        write_length(&mut out, match_code - ML_MASK);
                    } else {
                        out[token] += match_code as u8;
                    }

                    anchor = ip;

                    if ip >= mflimit_plus_one {
                        break 'main;
                    }

                    //  Fill the table for the position two back, which the search skipped.
                    let h = hash_position(src, ip - 2, table_type);
                    table[h] = (ip - 2) as u32;

                    //  Test the very next position before going back to the search.
                    let h = hash_position(src, ip, table_type);
                    let candidate = table[h] as usize;
                    table[h] = ip as u32;

                    let in_window = table_type == TableType::U16 || candidate + DISTANCE_MAX >= ip;
                    if in_window && read_u32(src, candidate) == read_u32(src, ip) {
                        token = out.len();
                        out.push(0);
                        match_index = candidate;
                        continue;
                    }

                    break;
                }

                ip += 1;
                forward_h = hash_position(src, ip, table_type);
            }
        }

        //  Encode the trailing literals.
        let last_run = src.len() - anchor;
        if last_run >= RUN_MASK {
            out.push((RUN_MASK << 4) as u8);
            write_length(&mut out, last_run - RUN_MASK);
        } else {
            out.push((last_run << 4) as u8);
        }
        out.extend_from_slice(&src[anchor..]);

        out
    }
}
