//! Compress and decompress a single DXA LZSS block. Use [`decoded_size`] to
//! check the output length before calling [`decode`]. For whole entries, use
//! [`Archive::read`](super::Archive::read) to handle all compression layers.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::dxa::lzss;
//!
//! let input = b"abcabcabcabc";
//! let block = lzss::encode(input, false);
//! assert_eq!(lzss::decoded_size(&block)?, input.len());
//! assert_eq!(lzss::decode(&block)?, input);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::error::DxaError;
use alloc::vec::Vec;

/// Shortest run the encoder will emit as a reference, subtracted from stored lengths.
const MIN_COMPRESS: usize = 4;
/// Bytes of stream header: decompressed size, total size, escape byte.
const HEADER_SIZE: usize = 9;
/// Most output bytes one source byte can ever stand for: a reference of at most
/// `(31 | 255 << 5) + MIN_COMPRESS` = 8195 bytes costs 4 source bytes.
const MAX_EXPANSION: usize = 2049;

/// The decompressed size a stream declares, without decoding it.
///
/// # Errors
///
/// [`DxaError::Truncated`] if `src` is shorter than the 9-byte header.
pub const fn decoded_size(src: &[u8]) -> Result<usize, DxaError> {
    if src.len() < HEADER_SIZE {
        return Err(DxaError::Truncated {
            what: "LZ stream header",
        });
    }
    Ok(u32::from_le_bytes([src[0], src[1], src[2], src[3]]) as usize)
}

/// Decompress a stream.
///
/// # Errors
///
/// [`DxaError::Truncated`] if the header is short or the stream ends mid-token, and
/// [`DxaError::Corrupt`] if a back-reference points before the start of the output or a run
/// overruns the declared output size.
#[allow(clippy::too_many_lines)]
pub fn decode(src: &[u8]) -> Result<Vec<u8>, DxaError> {
    let dest_size = decoded_size(src)?;

    let declared = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as usize;
    let mut remaining = declared.checked_sub(HEADER_SIZE).ok_or(DxaError::Corrupt {
        what: "LZ stream length below its own header",
    })?;

    let keycode = src[8];

    // `dest_size` is read straight off the stream, and a wrong key or a damaged file can make it
    // billions: an allocation abort rather than an error. A token takes at least 4 source bytes
    // to emit its longest run, so the output can't legitimately outgrow `MAX_EXPANSION` times the
    // input.
    if dest_size > src.len().saturating_mul(MAX_EXPANSION) {
        return Err(DxaError::Corrupt {
            what: "LZ stream's declared size exceeds what its body could ever decode to",
        });
    }

    // A size within that bound can still be more than there is memory for, on a 32-bit target
    // above all: that is an error too.
    let mut out = Vec::new();
    out.try_reserve_exact(dest_size).map_err(|_| DxaError::Corrupt {
        what: "LZ stream's declared size cannot be allocated",
    })?;
    let mut sp = HEADER_SIZE;

    // `remaining` counts source bytes, exactly as the C++ does; running out mid-token is an
    // error rather than a silent stop.
    let take = |sp: &mut usize, remaining: &mut usize, n: usize| -> Result<(), DxaError> {
        if *remaining < n || src.len() < *sp + n {
            return Err(DxaError::Truncated { what: "LZ stream" });
        }
        *sp += n;
        *remaining -= n;
        Ok(())
    };

    while remaining != 0 {
        if src.len() <= sp {
            return Err(DxaError::Truncated { what: "LZ stream" });
        }

        if src[sp] != keycode {
            let byte = src[sp];
            take(&mut sp, &mut remaining, 1)?;
            if out.len() == dest_size {
                return Err(DxaError::Corrupt {
                    what: "LZ output overrun",
                });
            }
            out.push(byte);
            continue;
        }

        if src.len() <= sp + 1 {
            return Err(DxaError::Truncated { what: "LZ stream" });
        }

        // A doubled escape byte encodes the escape byte itself.
        if src[sp + 1] == keycode {
            take(&mut sp, &mut remaining, 2)?;
            if out.len() == dest_size {
                return Err(DxaError::Corrupt {
                    what: "LZ output overrun",
                });
            }
            out.push(keycode);
            continue;
        }

        // Values above the escape byte were biased up by one when stored, to avoid colliding
        // with it.
        let mut code = u32::from(src[sp + 1]);
        if code > u32::from(keycode) {
            code -= 1;
        }
        take(&mut sp, &mut remaining, 2)?;

        let mut run = (code >> 3) as usize;
        if code & 0x4 != 0 {
            if src.len() <= sp {
                return Err(DxaError::Truncated { what: "LZ stream" });
            }
            run |= (src[sp] as usize) << 5;
            take(&mut sp, &mut remaining, 1)?;
        }
        run += MIN_COMPRESS;

        // The low two bits pick how wide the back-reference is.
        let width = match code & 0x3 {
            0 => 1,
            1 => 2,
            2 => 3,
            _ => {
                return Err(DxaError::Corrupt {
                    what: "LZ back-reference width",
                });
            }
        };
        if src.len() < sp + width {
            return Err(DxaError::Truncated { what: "LZ stream" });
        }
        let mut distance = match width {
            1 => src[sp] as usize,
            2 => u16::from_le_bytes([src[sp], src[sp + 1]]) as usize,
            _ => u16::from_le_bytes([src[sp], src[sp + 1]]) as usize | ((src[sp + 2] as usize) << 16),
        };
        take(&mut sp, &mut remaining, width)?;
        distance += 1;

        if distance > out.len() {
            return Err(DxaError::Corrupt {
                what: "LZ back-reference before start of output",
            });
        }
        if run > dest_size - out.len() {
            return Err(DxaError::Corrupt {
                what: "LZ output overrun",
            });
        }

        // A run may overlap its own output, repeating the `distance` bytes behind it: copy what is
        // there so far, which doubles on every turn.
        let from = out.len() - distance;
        let mut left = run;
        while left != 0 {
            let chunk = left.min(out.len() - from);
            out.extend_from_within(from..from + chunk);
            left -= chunk;
        }
    }

    if out.len() != dest_size {
        return Err(DxaError::Corrupt {
            what: "LZ stream produced the wrong length",
        });
    }

    Ok(out)
}

/// Longest run a single reference can encode.
const MAX_COPY_SIZE: usize = 0x1FFF + MIN_COMPRESS;
/// The furthest back a reference may point.
const MAX_POSITION: usize = 1 << 24;
/// How many list nodes a non-`max_press` search walks before giving up.
const MAX_SEARCH_LIST_NUM: u32 = 64;
/// Most sublists, for the largest inputs.
const MAX_SUBLIST_NUM: usize = 65536;
/// Nodes in the sliding-window ring, before it is trimmed to the input size.
const MAX_ADDRESS_LIST_NUM: usize = 1024 * 1024;
/// Marks a ring node that is not currently in any chain.
const UNUSED: u32 = 0xFFFF_FFFF;
/// Head slots reserved for the 65536 two-byte codes; sublist slots follow.
const PRIMARY_HEADS: usize = 65536;

/// One entry in a bucket's chain of earlier positions.
#[derive(Clone, Copy)]
struct Node {
    /// Next node in the chain, or `-1`.
    next: i32,
    /// Previous node, or `-(head_id + 1)` when the previous link is the chain head itself.
    prev: i32,
    /// Where in the input this node points.
    address: u32,
}

/// The match finder: DxLib's two-level hash of the next two bytes, then the third.
struct Finder {
    nodes: Vec<Node>,
    /// The first node of each chain, plus one, so that zero is "empty". Up to 67 MB.
    heads: Vec<u32>,
    /// Which sublist a two-byte code owns, plus one; zero if it has none.
    sublist_id: Vec<u32>,
    sublist_num: usize,
    sublist_max: usize,
    add_at: usize,
    mask: usize,
}

impl Finder {
    const fn empty() -> Self {
        Self {
            nodes: Vec::new(),
            heads: Vec::new(),
            sublist_id: Vec::new(),
            sublist_num: 0,
            sublist_max: 0,
            add_at: 0,
            mask: 0,
        }
    }

    /// Ready the tables for an input of `src_size` bytes. They keep their allocations between inputs, so a
    /// run of small files pays for clearing them, not for mapping fresh pages each time.
    fn reset(&mut self, src_size: usize) {
        let sublist_max = if src_size < 100 * 1024 {
            1
        } else if src_size < 3 * 1024 * 1024 {
            MAX_SUBLIST_NUM / 3
        } else {
            MAX_SUBLIST_NUM
        };

        let mut max_list_num = MAX_ADDRESS_LIST_NUM;
        if max_list_num > src_size {
            while (max_list_num >> 1) > 0x100 && (max_list_num >> 1) > src_size {
                max_list_num >>= 1;
            }
        }

        self.nodes.clear();
        self.nodes.resize(
            max_list_num,
            Node {
                next: -1,
                prev: -1,
                address: UNUSED,
            },
        );
        self.heads.clear();
        self.heads.resize(PRIMARY_HEADS + 256 * sublist_max, 0);
        self.sublist_id.clear();
        self.sublist_id.resize(PRIMARY_HEADS, 0);
        self.sublist_num = 0;
        self.sublist_max = sublist_max;
        self.add_at = 0;
        self.mask = max_list_num - 1;
    }

    /// Which chain the three bytes at `at` belong to.
    ///
    /// The first two select a primary bucket; the third picks one of 256 sublists under it, but
    /// only while the sublist budget lasts. A code first seen after the budget is spent chains
    /// off its primary slot instead, and stays there - which is why a small input, whose budget
    /// is exactly one sublist, behaves so differently from a large one.
    fn bucket(&mut self, src: &[u8], at: usize) -> usize {
        let code = usize::from(u16::from_le_bytes([src[at], src[at + 1]]));
        let third = usize::from(src[at + 2]);

        if let Some(id) = self.sublist_id[code].checked_sub(1) {
            return PRIMARY_HEADS + id as usize * 256 + third;
        }
        if self.sublist_num < self.sublist_max {
            let id = self.sublist_num;
            self.sublist_num += 1;
            self.sublist_id[code] = id as u32 + 1;
            return PRIMARY_HEADS + id * 256 + third;
        }
        code
    }

    /// The first node of a chain, or `-1` when it is empty.
    fn head(&self, head_id: usize) -> i32 {
        self.heads[head_id] as i32 - 1
    }

    fn set_head(&mut self, head_id: usize, node: i32) {
        self.heads[head_id] = (node + 1) as u32;
    }

    fn unlink(&mut self, node: usize) {
        let (prev, next) = (self.nodes[node].prev, self.nodes[node].next);
        if prev >= 0 {
            self.nodes[prev as usize].next = next;
        } else {
            self.set_head((-prev - 1) as usize, next);
        }
        if next >= 0 {
            self.nodes[next as usize].prev = prev;
        }
    }

    /// Push `address` onto the front of `head_id`'s chain, evicting the ring's oldest node.
    fn insert(&mut self, head_id: usize, address: usize) {
        let node = self.add_at;
        if self.nodes[node].address != UNUSED {
            self.unlink(node);
            self.nodes[node].address = UNUSED;
        }

        let first = self.head(head_id);
        self.nodes[node] = Node {
            next: first,
            prev: -(head_id as i32 + 1),
            address: address as u32,
        };
        if first >= 0 {
            self.nodes[first as usize].prev = node as i32;
        }
        self.set_head(head_id, node as i32);

        self.add_at = (self.add_at + 1) & self.mask;
    }
}

/// Matching bytes at `a` and `b`, capped as DxLib caps them.
fn run_length(src: &[u8], a: usize, b: usize) -> usize {
    let cap = MAX_COPY_SIZE.min(src.len() - a);
    let mut n = 0;
    while n < cap && src[a + n] == src[b + n] {
        n += 1;
    }
    n
}

/// Compress `src` into a DxLib LZ stream.
///
/// `max_press` lifts the cap on how many candidates the match search walks - DxLib's `MaxPress`.
/// Wolf's own packer leaves it off, so that is the setting `fixtures/dxa_lzss.bin` pins.
#[must_use]
pub fn encode(src: &[u8], max_press: bool) -> Vec<u8> {
    Encoder::new().encode(src, max_press)
}

/// [`encode`] with the match finder's tables kept between inputs, for a writer that packs many files.
pub(crate) struct Encoder {
    finder: Finder,
}

impl Encoder {
    pub(crate) const fn new() -> Self {
        Self {
            finder: Finder::empty(),
        }
    }

    /// As [`encode`].
    #[allow(clippy::too_many_lines)]
    pub(crate) fn encode(&mut self, src: &[u8], max_press: bool) -> Vec<u8> {
        let search_limit = if max_press { u32::MAX } else { MAX_SEARCH_LIST_NUM };
        let src_size = src.len();

        // The escape byte is the least frequent input byte, ties going to the highest value: the
        // comparison skips only on a strictly greater count, so an equal one still replaces.
        let keycode = {
            let mut table = [0u32; 256];
            for &byte in src {
                table[byte as usize] += 1;
            }
            let mut min = table[0];
            let mut code = 0u8;
            for (i, &count) in table.iter().enumerate().skip(1) {
                if min < count {
                    continue;
                }
                min = count;
                code = i as u8;
            }
            code
        };

        let mut out = Vec::with_capacity(src_size + src_size / 8 + HEADER_SIZE + 64);
        out.extend_from_slice(&(src_size as u32).to_le_bytes());
        // Patched with the total stream length once the body is known.
        out.extend_from_slice(&[0; 4]);
        out.push(keycode);

        let finder = &mut self.finder;
        finder.reset(src_size);
        let mut at = 0usize;

        while at < src_size {
            // Too little left to be worth a reference: emit a literal and move on, without even
            // registering the position.
            if at + MIN_COMPRESS >= src_size {
                if src[at] == keycode {
                    out.push(keycode);
                }
                out.push(src[at]);
                at += 1;
                continue;
            }

            let head_id = finder.bucket(src, at);

            // Pick the candidate that saves the most bytes, not the longest one: a long match that
            // needs a three-byte distance can lose to a shorter, nearer one.
            let mut best: Option<(usize, usize, usize, usize)> = None;
            let mut best_bonus = -1i32;

            let mut walked = 0u32;
            let mut cursor = finder.head(head_id);
            while walked < search_limit && cursor >= 0 {
                let node = cursor as usize;
                let next = finder.nodes[node].next;

                let distance = at - finder.nodes[node].address as usize;
                if distance >= MAX_POSITION {
                    // Out of range for good, so drop it from the chain - but keep walking from the
                    // link it still holds, exactly as the C++ does.
                    finder.unlink(node);
                    finder.nodes[node].address = UNUSED;
                    cursor = next;
                    walked += 1;
                    continue;
                }

                let run = run_length(src, at, at - distance);
                if run >= MIN_COMPRESS {
                    let run_size = usize::from(run - MIN_COMPRESS >= 0x20);
                    let addr_size = if distance < 0x100 {
                        0
                    } else if distance < 0x10000 {
                        1
                    } else {
                        2
                    };
                    let bonus = run as i32 - (3 + run_size as i32 + addr_size as i32);

                    if bonus > best_bonus {
                        best_bonus = bonus;
                        best = Some((run, distance, addr_size, run_size));
                    }
                }

                cursor = next;
                walked += 1;
            }

            finder.insert(head_id, at);

            let Some((run, distance, addr_size, run_size)) = best else {
                if src[at] == keycode {
                    out.push(keycode);
                }
                out.push(src[at]);
                at += 1;
                continue;
            };

            out.push(keycode);

            let stored_run = run - MIN_COMPRESS;
            let mut control = (((stored_run & 0x1F) << 3) | (run_size << 2) | addr_size) as u8;
            // A control byte equal to the escape byte would read back as a doubled literal, so
            // anything from there up is biased by one - which the decoder undoes.
            if control >= keycode {
                control += 1;
            }
            out.push(control);

            if run_size == 1 {
                out.push(((stored_run >> 5) & 0xFF) as u8);
            }

            // Zero means "one byte back", so the stored distance is one less.
            let stored = distance - 1;
            out.push(stored as u8);
            if addr_size > 0 {
                out.push((stored >> 8) as u8);
                if addr_size == 2 {
                    out.push((stored >> 16) as u8);
                }
            }

            // Register the positions the match skipped over, so later matches can still find them.
            if at + run < src_size {
                let mut j = 1;
                while j < run && at + j + 2 < src_size {
                    let head = finder.bucket(src, at + j);
                    finder.insert(head, at + j);
                    j += 1;
                }
            }

            at += run;
        }

        let total = out.len() as u32;
        out[4..8].copy_from_slice(&total.to_le_bytes());
        out
    }
}
