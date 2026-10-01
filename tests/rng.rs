//! The generators Wolf's ciphers are seeded from. Only the two that are standard algorithms have a
//! reference to hold them to: the Microsoft CRT's `rand()` and MT19937. Wolf's own xorshift32 and
//! seed scrambler have none, so nothing here pins them.

use fenriir::rng::{MsvcRand, Mt19937};

#[test]
fn msvc_rand_is_the_crts() {
    // The sequence every MSVC program gets from `srand(1)`.
    let mut rng = MsvcRand::new(1);
    let drawn: Vec<u32> = (0..10).map(|_| rng.next()).collect();
    assert_eq!(
        drawn,
        [41, 18467, 6334, 26500, 19169, 15724, 11478, 29358, 26962, 24464]
    );

    // And its definition, for seeds that exercise the wraparound: a 32-bit LCG whose 15 high-ish
    // bits are the output.
    for seed in [0u32, 2, 42, 0x5D9_3EBF, 0xFFFF_FFFF] {
        let mut rng = MsvcRand::new(seed);
        let mut state = seed;
        for draw in 0..64 {
            state = state.wrapping_mul(214_013).wrapping_add(2_531_011);
            assert_eq!(rng.next(), (state >> 16) & 0x7FFF, "seed {seed:#x} draw {draw}");
        }
    }
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    reason = "Fixture values are bounded or intentionally reduced to wire-format bytes."
)]
fn the_msvc_byte_forms_are_cuts_of_the_same_draw() {
    let mut whole = MsvcRand::new(1234);
    let mut bytes = MsvcRand::new(1234);
    let mut shifted = MsvcRand::new(1234);

    for _ in 0..32 {
        let draw = whole.next();
        assert_eq!(bytes.next_u8(), draw as u8);
        assert_eq!(shifted.next_shr12(), (draw >> 12) as u8);
    }
}

#[test]
fn mt19937_is_the_standard_one() {
    // The C++ standard requires the 10000th output of a default-seeded `std::mt19937` to be
    // 4123659995, and the first is the well-known 3499211612.
    let mut mt = Mt19937::new(5489);
    assert_eq!(mt.next(), 3_499_211_612);
    let mut tenthousandth = 0;
    for _ in 1..10_000 {
        tenthousandth = mt.next();
    }
    assert_eq!(tenthousandth, 4_123_659_995);
}
