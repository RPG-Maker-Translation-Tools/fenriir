//! Reproduce the random table Wolf Pro uses for key derivation. Allocate
//! [`RngData`] once and call [`run_chain`] with each seed pair. For a complete
//! AES key, use [`aes_key_gen`](super::keystream::aes_key_gen).
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```
//! use fenriir::crypt::customrng::{RngData, run_chain};
//!
//! let mut state = RngData::new();
//! run_chain(&mut state, 123, 456);
//! let first = state.data[0][0];
//! run_chain(&mut state, 123, 456);
//! assert_eq!(state.data[0][0], first);
//! ```

/// The generator state: three scalars plus a 32x256 table of `u32`.
///
/// 32 KiB, and the C++ keeps it on the stack. Box it if that matters where you are calling from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RngData {
    /// Feeds [`custom_rng1`] and [`custom_rng2`].
    pub seed1: u32,
    /// Feeds [`custom_rng3`].
    pub seed2: u32,
    /// Advances once per [`chain`] output and gates most of that function's extra draws.
    /// Global across rows, not per row.
    pub counter: u32,
    /// The table [`run_chain`] fills and [`a_lot_of_rng_stuff`] samples.
    pub data: [[u32; Self::INNER_LEN]; Self::OUTER_LEN],
}

impl RngData {
    /// Rows in [`RngData::data`].
    pub const OUTER_LEN: usize = 0x20;
    /// Entries per row of [`RngData::data`].
    pub const INNER_LEN: usize = 0x100;
    /// Bytes of derived key material - 16 for the AES key, 16 for the IV, 16 discarded.
    pub const DATA_LEN: usize = 0x30;

    /// A zeroed state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            seed1: 0,
            seed2: 0,
            counter: 0,
            #[allow(clippy::large_stack_arrays)]
            data: [[0; Self::INNER_LEN]; Self::OUTER_LEN],
        }
    }
}

impl Default for RngData {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[allow(clippy::verbose_bit_mask)]
const fn rng1(seed1: &mut u32) -> u32 {
    let s1 = *seed1;

    let seed_p1 = s1 ^ (((s1 << 11) ^ s1) >> 8);
    let seed = (s1 << 11) ^ seed_p1;

    let mut state = 1_664_525u32.wrapping_mul(seed).wrapping_add(1_013_904_223);

    let mut state_mod = if (13u32.wrapping_mul(seed_p1).wrapping_add(95) & 1) == 0 {
        state / 8
    } else {
        state.wrapping_mul(4)
    };
    state ^= state_mod;

    if state & 0x400 != 0 {
        state ^= state << 21;
        state_mod = state >> 9;
    } else {
        state ^= state.wrapping_mul(4);
        state_mod = state >> 22;
    }
    state ^= state_mod;

    if state & 0xFFFFF == 0 {
        state = state.wrapping_add(256);
    }

    *seed1 = state;
    state
}

const fn rng2(seed1: &mut u32) -> u32 {
    let seed = *seed1;

    let mut state = 1_664_525u32.wrapping_mul(seed).wrapping_add(1_013_904_223);
    let state_mod = (seed & 7) + 1;

    if state.is_multiple_of(3) {
        state ^= state << state_mod;
    } else if state % 3 == 1 {
        state ^= state >> state_mod;
    } else {
        state = (!state).wrapping_add(state << state_mod);
    }

    if state == 0 {
        state = 0x0017_3BEF;
    } else if state as u16 == 0 {
        state ^= 0x55AA_55AA;
    }

    *seed1 = state;
    state
}

#[allow(clippy::verbose_bit_mask)]
const fn rng3(seed2: &mut u32) -> u32 {
    let seed = *seed2;

    let mut state = 1_566_083_941u32.wrapping_mul(seed) ^ 292_331_520u32.wrapping_mul(seed);
    state ^= (state >> 17) ^ 32u32.wrapping_mul(state ^ (state >> 17));
    // `&` binds tighter than `^` in C, so the mask applies only to the inner term.
    state = 69069u32.wrapping_mul(state ^ ((state ^ (state >> 11)) & 0x3FFF_FFFF));

    if state == 0 {
        state = 1_566_083_941;
    } else {
        if state as u16 == 0 {
            state ^= 0x59A6_F141;
        }
        if state & 0xFFFFF == 0 {
            state = state.wrapping_add(256);
        }
    }

    *seed2 = state;
    state
}

/// LCG plus two data-dependent xorshift branches, driven by `seed1`.
pub const fn custom_rng1(rd: &mut RngData) -> u32 {
    rng1(&mut rd.seed1)
}

/// LCG with a three-way branch on `state % 3`, driven by `seed1`.
pub const fn custom_rng2(rd: &mut RngData) -> u32 {
    rng2(&mut rd.seed1)
}

/// Multiply-xorshift chain driven by `seed2`.
pub const fn custom_rng3(rd: &mut RngData) -> u32 {
    rng3(&mut rd.seed2)
}

#[allow(clippy::verbose_bit_mask)]
fn chain_row(seed1: &mut u32, seed2: &mut u32, counter: &mut u32, data: &mut [u32; RngData::INNER_LEN]) {
    for (i, slot) in data.iter_mut().enumerate() {
        let rn = rng2(seed1);
        let mut d = rn ^ rng3(seed2);

        *counter = counter.wrapping_add(1);
        if *counter & 1 == 0 {
            d = d.wrapping_add(rng3(seed2));
        }

        let c = *counter;

        if c.is_multiple_of(3) {
            d ^= rng1(seed1).wrapping_add(3);
        }
        if c.is_multiple_of(7) {
            d = d.wrapping_add(rng3(seed2).wrapping_add(1));
        }
        if c & 7 == 0 {
            d = d.wrapping_mul(rng1(seed1));
        }
        // Note this one keys off the row index and the *current* seed1, not the counter.
        if (i as u32).wrapping_add(*seed1).is_multiple_of(5) {
            d ^= rng1(seed1);
        }
        if c.is_multiple_of(9) {
            d = d.wrapping_add(rng2(seed1).wrapping_add(4));
        }
        if c.is_multiple_of(0x18) {
            d = d.wrapping_add(rng2(seed1).wrapping_add(7));
        }
        if c.is_multiple_of(0x1F) {
            d = d.wrapping_add(3u32.wrapping_mul(rng3(seed2)));
        }
        if c.is_multiple_of(0x3D) {
            d = d.wrapping_add(rng3(seed2).wrapping_add(1));
        }
        if c.is_multiple_of(0xA1) {
            d = d.wrapping_add(rng2(seed1));
        }
        if rn as u16 == 256 {
            d = d.wrapping_add(3u32.wrapping_mul(rng3(seed2)));
        }

        *slot = d;
    }
}

/// Fill one 256-entry row, mixing in extra draws on a dozen different counter conditions.
pub fn chain(rd: &mut RngData, data: &mut [u32; RngData::INNER_LEN]) {
    chain_row(&mut rd.seed1, &mut rd.seed2, &mut rd.counter, data);
}

/// Seed the state and fill every row of the table.
pub fn run_chain(rd: &mut RngData, seed1: u32, seed2: u32) {
    rd.seed1 = seed1;
    rd.seed2 = seed2;
    rd.counter = 0;

    // The C++ also calls srand(seed1) here. Nothing in the chain reads the CRT RNG, so the call
    // only matters for what a *later* caller inherits - and every one of those seeds it itself.

    for row in &mut rd.data {
        chain_row(&mut rd.seed1, &mut rd.seed2, &mut rd.counter, row);
    }
}

/// Walk the table, folding samples of it into `crypt_data`.
///
/// The iteration count extends itself when case `0x11` comes up, capped at 50 - and the cap is
/// checked at the *end* of each pass, so it can briefly exceed 50 before being clamped.
#[allow(clippy::verbose_bit_mask)]
pub fn a_lot_of_rng_stuff(
    rd: &mut RngData,
    mut a2: u32,
    mut a3: u32,
    idx: usize,
    crypt_data: &mut [u8; RngData::DATA_LEN],
) {
    let mut itrs = 20u32;
    let mut i = 0u32;

    while i < itrs {
        let idx1 = ((a2 ^ custom_rng1(rd)) & 0x1F) as usize;
        let idx2 = ((a3 ^ custom_rng2(rd)) & 0xFF) as usize;
        a3 = rd.data[idx1][idx2];

        match a2.wrapping_add(rd.counter) % 0x14 {
            1 => {
                let row = (a2.wrapping_add(5) & 0x1F) as usize;
                chain_row(&mut rd.seed1, &mut rd.seed2, &mut rd.counter, &mut rd.data[row]);
            }
            2 => a3 ^= custom_rng1(rd),
            5 => {
                if a2 & 0xFFFFF == 0 {
                    crypt_data[idx] ^= custom_rng3(rd) as u8;
                }
            }
            9 | 0xE => {
                let slot = (custom_rng2(rd) % RngData::DATA_LEN as u32) as usize;
                crypt_data[slot] = crypt_data[slot].wrapping_add(a3 as u8);
            }
            0xB => crypt_data[idx] ^= custom_rng1(rd) as u8,
            0x11 => itrs += 1,
            0x13 if a2 as u16 == 0 => crypt_data[idx] ^= custom_rng2(rd) as u8,
            _ => {}
        }

        a2 = a2.wrapping_add(custom_rng3(rd));

        if itrs > 50 {
            itrs = 50;
        }
        i += 1;
    }

    crypt_data[idx] = crypt_data[idx].wrapping_add(a3 as u8);
}
