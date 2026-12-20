//! Compress and decompress a single DXA Huffman block. Use [`decoded_size`] to
//! check the output length before calling [`decode`]. For whole entries, use
//! [`Archive::read`](super::Archive::read) to handle all compression layers.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//!
//! ```
//! use fenriir::dxa::huffman;
//!
//! let input = b"abcabcabcabc";
//! let block = huffman::encode(input);
//! assert_eq!(huffman::decoded_size(&block)?, input.len());
//! assert_eq!(huffman::decode(&block)?, input);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use crate::error::DxaError;
use alloc::{vec, vec::Vec};

/// Distinct byte values, and therefore leaf nodes.
const SYMBOLS: usize = 256;
/// Leaves plus internal nodes. The last one, index 510, is the root.
const NODES: usize = SYMBOLS + 255;
/// The root's index.
const ROOT: usize = NODES - 1;
/// How many bits the lookup table indexes.
const LUT_BITS: usize = 9;

/// How close to the end of the output the bit-by-bit fallback takes over.
///
/// The table path reads `press_data[i + 1]`, so it cannot be used once the end of the buffer is
/// within reach.
const TAIL_BYTES: usize = 17;

/// A big-endian bit reader, used only for the header.
struct BitReader<'a> {
    buf: &'a [u8],
    bytes: usize,
    bits: u8,
}

impl<'a> BitReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, bytes: 0, bits: 0 }
    }

    /// Read `count` bits, most significant first.
    fn read(&mut self, count: u8) -> Result<u64, DxaError> {
        let mut result = 0u64;
        for i in 0..count {
            let byte = *self
                .buf
                .get(self.bytes)
                .ok_or(DxaError::Truncated { what: "Huffman header" })?;

            result |= u64::from((byte >> (7 - self.bits)) & 1) << (count - 1 - i);

            self.bits += 1;
            if self.bits == 8 {
                self.bytes += 1;
                self.bits = 0;
            }
        }
        Ok(result)
    }

    /// Bytes consumed so far, rounding a partial byte up.
    const fn bytes_used(&self) -> usize {
        self.bytes + if self.bits != 0 { 1 } else { 0 }
    }
}

/// What a stream's header declares.
struct Header {
    original_size: usize,
    /// Byte offset at which the compressed body starts.
    head_size: usize,
    /// Per-symbol frequencies, delta-coded in the header.
    weights: [u16; SYMBOLS],
}

fn read_header(press: &[u8]) -> Result<Header, DxaError> {
    let mut bits = BitReader::new(press);

    let width = bits.read(6)? as u8 + 1;
    let original_size = usize::try_from(bits.read(width)?).map_err(|_| DxaError::Corrupt {
        what: "Huffman stream's declared size exceeds platform address space",
    })?;

    let width = bits.read(6)? as u8 + 1;
    let _press_size = bits.read(width)?;

    // Frequencies are stored as signed deltas from the previous symbol's, each with its own
    // width. The first entry's sign bit is read but ignored.
    let mut weights = [0u16; SYMBOLS];
    for i in 0..SYMBOLS {
        let bit_num = (bits.read(3)? as u8 + 1) * 2;
        let minus = bits.read(1)? == 1;
        let delta = bits.read(bit_num)? as u16;

        weights[i] = if i == 0 {
            delta
        } else if minus {
            weights[i - 1].wrapping_sub(delta)
        } else {
            weights[i - 1].wrapping_add(delta)
        };
    }

    Ok(Header {
        original_size,
        head_size: bits.bytes_used(),
        weights,
    })
}

#[derive(Clone, Copy)]
struct Node {
    weight: u64,
    parent: i32,
    children: [i32; 2],
    /// Which branch this node is off its parent: 0 or 1.
    index: u8,
    /// Depth from the root, i.e. how many bits the code for this node is.
    bit_num: u32,
    /// The first 16 bits of the code, root-first in *ascending* bit order.
    ///
    /// Only meaningful for `bit_num <= 16`, which is all the lookup table needs.
    code: u16,
}

/// A tree of leaves carrying `weights`, nothing merged yet.
fn leaves(weights: impl Iterator<Item = u64>) -> [Node; NODES] {
    let mut nodes = [Node {
        weight: 0,
        parent: -1,
        children: [-1, -1],
        index: 0,
        bit_num: 0,
        code: 0,
    }; NODES];

    for (node, weight) in nodes.iter_mut().zip(weights) {
        node.weight = weight;
    }
    nodes
}

/// Join the two lightest unparented nodes until one root is left.
///
/// The scan is linear and its tie-breaking falls out of the scan order rather than from any rule (a
/// heap gives different, incompatible codes), so the encoder and the decoder have to share this.
const fn merge(nodes: &mut [Node; NODES]) {
    // The unattached nodes, in index order. Every merge consumes two and appends the new one, whose
    // index is the highest so far, so the order the scan sees them in is the same as walking every
    // node and skipping the attached ones - without the visits to the attached.
    // Their weights sit beside them, so the scan reads one array instead of chasing indices.
    let mut live = [0u16; SYMBOLS];
    let mut weights = [0u64; SYMBOLS];
    let mut count = 0;
    while count < SYMBOLS {
        live[count] = count as u16;
        weights[count] = nodes[count].weight;
        count += 1;
    }
    let mut next = SYMBOLS;

    while count > 1 {
        // `min1` is the lightest, `min2` the next; each is a position in `live`.
        let (mut min1, mut min2) = (usize::MAX, usize::MAX);

        let mut at = 0;
        while at < count {
            let weight = weights[at];
            if min1 == usize::MAX || weights[min1] > weight {
                min2 = min1;
                min1 = at;
            } else if min2 == usize::MAX || weights[min2] > weight {
                min2 = at;
            }
            at += 1;
        }

        let (a, b) = (live[min1] as usize, live[min2] as usize);
        nodes[next].parent = -1;
        let merged = weights[min1] + weights[min2];
        nodes[next].weight = merged;
        nodes[next].children = [a as i32, b as i32];

        nodes[a].index = 0;
        nodes[b].index = 1;
        nodes[a].parent = next as i32;
        nodes[b].parent = next as i32;

        // Drop the higher position first, so the lower one has not moved.
        let (low, high) = if min1 < min2 { (min1, min2) } else { (min2, min1) };
        let mut shift = high;
        while shift + 1 < count {
            live[shift] = live[shift + 1];
            weights[shift] = weights[shift + 1];
            shift += 1;
        }
        shift = low;
        while shift + 2 < count {
            live[shift] = live[shift + 1];
            weights[shift] = weights[shift + 1];
            shift += 1;
        }
        live[count - 2] = next as u16;
        weights[count - 2] = merged;

        next += 1;
        count -= 1;
    }
}

/// Rebuild the tree the stream was coded with.
fn build_tree(weights: &[u16; SYMBOLS]) -> [Node; NODES] {
    let mut nodes = leaves(weights.iter().map(|weight| u64::from(*weight)));
    merge(&mut nodes);

    // Each node's code is the branch it took at every step from the root down to it: its parent's
    // code plus its own branch at bit `depth - 1`. A parent always has a higher index than its
    // children, so going from the root's end down finds every parent finished.
    for i in (0..NODES - 1).rev() {
        let parent = nodes[i].parent as usize;
        let depth = nodes[parent].bit_num + 1;
        nodes[i].bit_num = depth;

        let mut code = nodes[parent].code;
        if depth <= 16 {
            code |= u16::from(nodes[i].index) << (depth - 1);
        }
        nodes[i].code = code;
    }

    nodes
}

/// For every 9-bit prefix, the first node whose code that prefix starts with.
fn build_lut(nodes: &[Node; NODES]) -> [i32; 1 << LUT_BITS] {
    let mut lut = [-1i32; 1 << LUT_BITS];

    for (j, node) in nodes.iter().enumerate().take(NODES - 1) {
        let bits = node.bit_num as usize;
        if bits == 0 || bits > LUT_BITS {
            continue;
        }
        // Every prefix ending in this code's bits, unless an earlier node has claimed it.
        let first = usize::from(node.code) & ((1 << bits) - 1);
        for slot in lut.iter_mut().skip(first).step_by(1 << bits) {
            if *slot == -1 {
                *slot = j as i32;
            }
        }
    }

    lut
}

/// The decompressed size a stream declares, without decoding it.
///
/// # Errors
///
/// [`DxaError::Truncated`] if the header does not fit in `press`.
pub fn decoded_size(press: &[u8]) -> Result<usize, DxaError> {
    Ok(read_header(press)?.original_size)
}

/// Decompress a stream.
///
/// # Errors
///
/// [`DxaError::Truncated`] if the header or body runs past the end of `press`, and
/// [`DxaError::Corrupt`] if the bit stream leads somewhere the tree does not go.
pub fn decode(press: &[u8]) -> Result<Vec<u8>, DxaError> {
    let header = read_header(press)?;
    if header.original_size == 0 {
        return Ok(Vec::new());
    }

    let nodes = build_tree(&header.weights);
    let lut = build_lut(&nodes);

    let body = press
        .get(header.head_size..)
        .ok_or(DxaError::Truncated { what: "Huffman body" })?;
    if body.is_empty() {
        return Err(DxaError::Truncated { what: "Huffman body" });
    }

    // `original_size` is an attacker/corruption-controlled field read straight off the stream (up
    // to 64 bits wide - see `read_header`), so it has to be sanity-checked before it drives an
    // allocation: a wrong decryption key or truncated file can hand back a number in the
    // quadrillions, which is an instant OOM abort rather than a catchable error. Every symbol this
    // decoder emits consumes at least one bit of `body` (Huffman's minimum code length), so the
    // decoded byte count can never legitimately exceed the number of bits available.
    if header.original_size > body.len().saturating_mul(8) {
        return Err(DxaError::Corrupt {
            what: "Huffman stream's declared size exceeds what its body could ever decode to",
        });
    }

    let mut out = Vec::new();
    out.try_reserve_exact(header.original_size)
        .map_err(|_| DxaError::Corrupt {
            what: "Huffman stream's declared size could not be allocated",
        })?;
    out.resize(header.original_size, 0);

    let mut at = 0usize;
    let mut bit_counter = 0u32;
    let mut bit_data = u32::from(body[0]);

    // Reading the next byte is only safe while one exists; `byte` turns the C++'s unchecked
    // indexing into an error at the same points.
    let byte = |i: usize| {
        body.get(i)
            .copied()
            .map(u32::from)
            .ok_or(DxaError::Truncated { what: "Huffman body" })
    };

    for (i, slot) in out.iter_mut().enumerate() {
        // The C++ writes this as `i >= original_size - 17`, which wraps for outputs shorter than
        // 17 bytes and sends them down the lookahead path. Both paths decode the same bits, so
        // taking the safe form here changes nothing except that it cannot read out of bounds.
        let mut node = if i + TAIL_BYTES >= header.original_size {
            ROOT as i32
        } else {
            if bit_counter == 8 {
                at += 1;
                bit_data = byte(at)?;
                bit_counter = 0;
            }

            // Assemble 9 bits: what is left of the current byte, plus the next one above it.
            bit_data = (bit_data | (byte(at + 1)? << (8 - bit_counter))) & 0x1FF;

            let found = lut[bit_data as usize];
            if found < 0 {
                return Err(DxaError::Corrupt {
                    what: "Huffman prefix matches no node",
                });
            }

            bit_counter += nodes[found as usize].bit_num;
            if bit_counter >= 16 {
                at += 2;
                bit_counter -= 16;
                bit_data = byte(at)? >> bit_counter;
            } else if bit_counter >= 8 {
                at += 1;
                bit_counter -= 8;
                bit_data = byte(at)? >> bit_counter;
            } else {
                bit_data >>= nodes[found as usize].bit_num;
            }

            found
        };

        // Whether we started at the root or at a prefix node, descend to a leaf one bit at a time.
        while node > 255 {
            if bit_counter == 8 {
                at += 1;
                bit_data = byte(at)?;
                bit_counter = 0;
            }

            let branch = (bit_data & 1) as usize;
            bit_data >>= 1;
            bit_counter += 1;

            node = nodes[node as usize].children[branch];
            if node < 0 {
                return Err(DxaError::Corrupt {
                    what: "Huffman tree walk left the tree",
                });
            }
        }

        *slot = node as u8;
    }

    Ok(out)
}

/// A bit writer, MSB-first within each byte - the order the header uses.
struct BitWriter {
    out: Vec<u8>,
    bits: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self { out: vec![0], bits: 0 }
    }

    fn write(&mut self, bit_num: u32, data: u64) {
        for i in 0..bit_num {
            let bit = (data >> (bit_num - 1 - i)) & 1;
            let at = self.out.len() - 1;
            self.out[at] |= (bit as u8) << (7 - self.bits);
            self.bits += 1;
            if self.bits == 8 {
                self.bits = 0;
                self.out.push(0);
            }
        }
    }

    /// Bytes written so far, counting a partly-filled one.
    fn into_bytes(mut self) -> Vec<u8> {
        // The writer always keeps one byte ahead; drop it when nothing landed in it.
        if self.bits == 0 && self.out.len() > 1 {
            self.out.pop();
        }
        self.out
    }
}

/// Smallest `i` in `1..64` with `data < 1 << i`, else 64. DxLib's `BitStream_GetBitNum`.
fn bit_num(data: u64) -> u32 {
    for i in 1..64 {
        if data < (1u64 << i) {
            return i;
        }
    }
    64
}

/// Compress `src` into a DxLib Huffman stream.
///
/// A faithful port of `Huffman_Encode`, and byte-identical to it. Three things carry the whole
/// format and are easy to get subtly wrong: the weights are *normalised* to a 16-bit ratio before
/// the tree is built, the tree is built by a repeated linear two-minimum scan whose tie-breaking
/// falls out of the scan order rather than from any rule (a heap gives different, incompatible
/// codes), and the two halves of the file use opposite bit orders - MSB-first for the header,
/// LSB-first for the body.
#[must_use]
pub fn encode(src: &[u8]) -> Vec<u8> {
    let mut counts = [0u64; SYMBOLS];
    for &byte in src {
        counts[byte as usize] += 1;
    }

    // Ratios out of 0xffff, which is what makes the frequency table small enough to ship in the
    // header. DxLib divides unguarded here and so cannot encode an empty buffer at all; leaving
    // the weights at zero is the only sane reading of what it would have meant.
    if !src.is_empty() {
        for count in &mut counts {
            *count = *count * 0xFFFF / src.len() as u64;
        }
    }

    let mut nodes = leaves(counts.into_iter());
    merge(&mut nodes);

    // Each symbol's code is the branch indices from the root down, so collect them leaf-first and
    // reverse into one flat buffer instead of 256 small `Vec`s.
    let mut code_bits = Vec::with_capacity(SYMBOLS * 8);
    let mut code_ranges = [(0usize, 0usize); SYMBOLS];
    for (symbol, range) in code_ranges.iter_mut().enumerate() {
        let start = code_bits.len();
        let mut at = symbol;
        while nodes[at].parent != -1 {
            code_bits.push(nodes[at].index);
            at = nodes[at].parent as usize;
        }
        code_bits[start..].reverse();
        *range = (start, code_bits.len());
    }

    // Body: every symbol's code, LSB-first into each byte.
    let mut body = vec![0u8; 1];
    let mut bit = 0u32;
    for &byte in src {
        let (start, end) = code_ranges[byte as usize];
        for &b in &code_bits[start..end] {
            if bit == 8 {
                body.push(0);
                bit = 0;
            }
            let at = body.len() - 1;
            body[at] |= b << bit;
            bit += 1;
        }
    }

    // Header: the two sizes, then the 256 weights as signed deltas.
    let mut head = BitWriter::new();

    // The original size declares one less than it writes; the packed size declares exactly what it
    // writes, and the decoder adds one to both. The asymmetry is DxLib's, and wastes a bit.
    let n = bit_num(src.len() as u64).saturating_sub(1);
    head.write(6, u64::from(n));
    head.write(n + 1, src.len() as u64);

    let n = bit_num(body.len() as u64);
    head.write(6, u64::from(n));
    head.write(n + 1, body.len() as u64);

    let mut previous = 0i64;
    for node in &nodes[..SYMBOLS] {
        let delta = node.weight as i64 - previous;
        previous = node.weight as i64;

        let minus = delta < 0;
        let magnitude = delta.unsigned_abs();

        let n = bit_num(magnitude).div_ceil(2).saturating_sub(1);
        head.write(3, u64::from(n));
        head.write(1, u64::from(minus));
        head.write((n + 1) * 2, magnitude);
    }

    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}
