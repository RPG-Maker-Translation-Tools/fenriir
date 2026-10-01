//! The three random number generators Wolf's encryption is built on.
//!
//! None of them is a security primitive and none of them is interchangeable with a Rust one:
//!
//! - [`MsvcRand`] is the Microsoft CRT's `rand()`. It is *the* RNG in this codebase - every bare
//!   `srand`/`rand` in UberWolf, and everything routed through its `wolf::crypt::rng` wrapper,
//!   is this 32-bit LCG truncated to 15 bits. Its exact output is load-bearing, so it is
//!   reimplemented here rather than called through any platform library.
//! - [`Mt19937`] is `std::mt19937`, used by the Wolf 3.3 data-file decryptor.
//! - [`XorShift32`] is a plain xorshift used by the Wolf 3.5 paths. UberWolf keeps its state in a
//!   function-local `static`; here it is an ordinary value, because the sequence is
//!   order-dependent and a hidden global makes that impossible to reason about.

/// The Microsoft CRT's `rand()`.
///
/// `state = state * 214013 + 2531011`, yielding bits 16..31 of the new state. Seeded state is the
/// seed itself, and an unseeded CRT starts at 1 - matching [`Default`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsvcRand {
    state: u32,
}

impl MsvcRand {
    /// `srand(seed)`.
    #[must_use]
    #[inline]
    pub const fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    /// `rand()` - a value in `0..=0x7FFF`.
    #[inline]
    pub const fn next(&mut self) -> u32 {
        self.state = self.state.wrapping_mul(214_013).wrapping_add(2_531_011);
        (self.state >> 16) & 0x7FFF
    }

    /// `rand()` truncated to a byte, which is how most call sites consume it.
    #[inline]
    pub const fn next_u8(&mut self) -> u8 {
        self.next() as u8
    }

    /// XOR `data` with the next `data.len()` bytes of the stream - what a `.project` is obfuscated
    /// with.
    pub fn xor(&mut self, data: &mut [u8]) {
        for byte in data {
            *byte ^= self.next_u8();
        }
    }

    /// `rand() >> 12` - the form the Wolf 2.x file obfuscation XORs with.
    #[inline]
    pub const fn next_shr12(&mut self) -> u8 {
        (self.next() >> 12) as u8
    }
}

impl Default for MsvcRand {
    #[inline]
    fn default() -> Self {
        Self::new(1)
    }
}

/// `std::mt19937` - the reference 32-bit Mersenne Twister.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Mt19937 {
    state: [u32; Self::N],
    index: usize,
}

impl Mt19937 {
    const N: usize = 624;
    const M: usize = 397;
    const MATRIX_A: u32 = 0x9908_B0DF;
    const UPPER_MASK: u32 = 0x8000_0000;
    const LOWER_MASK: u32 = 0x7FFF_FFFF;

    /// Seed with the standard Knuth initialiser, as `std::mt19937`'s `seed(x)` does.
    #[must_use]
    pub fn new(seed: u32) -> Self {
        let mut state = [0u32; Self::N];
        state[0] = seed;
        for i in 1..Self::N {
            let prev = state[i - 1];
            state[i] = 1_812_433_253u32
                .wrapping_mul(prev ^ (prev >> 30))
                .wrapping_add(i as u32);
        }
        Self { state, index: Self::N }
    }

    /// The next 32-bit output.
    pub fn next(&mut self) -> u32 {
        if self.index >= Self::N {
            self.twist();
        }

        let mut y = self.state[self.index];
        self.index += 1;

        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^ (y >> 18)
    }

    fn twist(&mut self) {
        for i in 0..Self::N {
            let y = (self.state[i] & Self::UPPER_MASK) | (self.state[(i + 1) % Self::N] & Self::LOWER_MASK);
            let mut next = self.state[(i + Self::M) % Self::N] ^ (y >> 1);
            if y & 1 != 0 {
                next ^= Self::MATRIX_A;
            }
            self.state[i] = next;
        }
        self.index = 0;
    }
}

/// The xorshift32 used by the Wolf 3.5 paths (shifts 11 / 19 / 7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XorShift32 {
    state: u32,
}

impl XorShift32 {
    /// Seed the generator. A zero seed is a fixed point, exactly as upstream.
    #[must_use]
    #[inline]
    pub const fn new(seed: u32) -> Self {
        Self { state: seed }
    }

    /// Advance and return the new state.
    #[inline]
    pub const fn next(&mut self) -> u32 {
        self.state ^= self.state << 0xB;
        self.state ^= self.state >> 0x13;
        self.state ^= self.state << 0x7;
        self.state
    }
}

/// Scramble three header bytes into an [`Mt19937`] seed.
///
/// `wolf::crypt::utils::genMTSeed`.
#[must_use]
#[inline]
pub const fn gen_mt_seed(seeds: [u8; 3]) -> u32 {
    let x = ((seeds[0] as u32) << 16) | ((seeds[1] as u32) << 8) | seeds[2] as u32;
    let y = (x << 13) ^ x;
    let z = (y >> 17) ^ y;
    z ^ (z << 5)
}
