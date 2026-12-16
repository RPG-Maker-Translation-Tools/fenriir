//! Transform part of a Wolf archive with [`Cipher::apply_at`]. Create a fresh
//! [`Cipher`] for each absolute byte offset because the call advances its counter.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```
//! use fenriir::crypt::chacha20::Cipher;
//!
//! let (key, nonce) = ([1; 32], [2; 12]);
//! let mut chunk = *b"example";
//! Cipher::new(&key, &nonce).apply_at(128, &mut chunk);
//! Cipher::new(&key, &nonce).apply_at(128, &mut chunk);
//! assert_eq!(&chunk, b"example");
//! ```

/// Bytes of a ChaCha20 key.
pub const KEY_SIZE: usize = 32;
/// Bytes of a ChaCha20 nonce.
pub const NONCE_SIZE: usize = 12;

const BLOCK_SIZE: usize = 64;

/// A keyed ChaCha20 state.
///
/// The counter advances as blocks are produced, so a `Cipher` is consumed by use. Build a fresh
/// one for each independent stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cipher {
    state: [u32; 16],
}

#[inline]
const fn pack4(a: &[u8]) -> u32 {
    u32::from_le_bytes([a[0], a[1], a[2], a[3]])
}

impl Cipher {
    /// Key the cipher. The counter starts at 1, as upstream.
    #[must_use]
    pub fn new(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> Self {
        const MAGIC: &[u8; 16] = b"expand 32-byte k";

        let mut state = [0u32; 16];
        for i in 0..4 {
            state[i] = pack4(&MAGIC[i * 4..]);
        }
        for i in 0..8 {
            state[4 + i] = pack4(&key[i * 4..]);
        }

        state[12] = 1;
        for i in 0..3 {
            state[13 + i] = pack4(&nonce[i * 4..]);
        }

        Self { state }
    }

    /// Produce the next keystream block and advance the counter.
    fn block_next(&mut self) -> [u32; 16] {
        let mut ks = self.state;

        macro_rules! quarter_round {
            ($x:ident, $a:expr, $b:expr, $c:expr, $d:expr) => {
                $x[$a] = $x[$a].wrapping_add($x[$b]);
                $x[$d] = ($x[$d] ^ $x[$a]).rotate_left(16);
                $x[$c] = $x[$c].wrapping_add($x[$d]);
                $x[$b] = ($x[$b] ^ $x[$c]).rotate_left(12);
                $x[$a] = $x[$a].wrapping_add($x[$b]);
                $x[$d] = ($x[$d] ^ $x[$a]).rotate_left(8);
                $x[$c] = $x[$c].wrapping_add($x[$d]);
                $x[$b] = ($x[$b] ^ $x[$c]).rotate_left(7);
            };
        }

        for _ in 0..10 {
            quarter_round!(ks, 0, 4, 8, 12);
            quarter_round!(ks, 1, 5, 9, 13);
            quarter_round!(ks, 2, 6, 10, 14);
            quarter_round!(ks, 3, 7, 11, 15);
            quarter_round!(ks, 0, 5, 10, 15);
            quarter_round!(ks, 1, 6, 11, 12);
            quarter_round!(ks, 2, 7, 8, 13);
            quarter_round!(ks, 3, 4, 9, 14);
        }

        for (out, base) in ks.iter_mut().zip(self.state) {
            *out = out.wrapping_add(base);
        }

        // 64-bit counter: on wrap it borrows the first nonce word.
        self.state[12] = self.state[12].wrapping_add(1);
        if self.state[12] == 0 {
            self.state[13] = self.state[13].wrapping_add(1);
        }

        ks
    }

    /// XOR `data` with the keystream as it stands `pos` bytes into the stream.
    ///
    /// Consumes the counter offset: calling this twice with the same `pos` on one `Cipher` does
    /// **not** produce the same keystream, because `pos / 64` is *added* to the counter rather
    /// than assigned. That is upstream's behaviour, and every caller builds a fresh cipher.
    pub fn apply_at(&mut self, pos: u64, data: &mut [u8]) {
        let mut offset = (pos % BLOCK_SIZE as u64) as usize;
        let blocks = pos / BLOCK_SIZE as u64;
        let (low, carry) = self.state[12].overflowing_add(blocks as u32);
        self.state[12] = low;
        self.state[13] = self.state[13]
            .wrapping_add((blocks >> 32) as u32)
            .wrapping_add(u32::from(carry));

        let mut position = 0;
        while position < data.len() {
            let steps = (BLOCK_SIZE - offset).min(data.len() - position);
            let ks = self.block_next();

            let bytes: [u8; BLOCK_SIZE] = {
                let mut b = [0u8; BLOCK_SIZE];
                for (chunk, word) in b.as_chunks_mut::<4>().0.iter_mut().zip(ks) {
                    chunk.copy_from_slice(&word.to_le_bytes());
                }
                b
            };

            for i in 0..steps {
                data[position + i] ^= bytes[offset + i];
            }

            position += steps;
            offset = 0;
        }
    }
}
