//! Wolf's SHA-512, used only by the Wolf 3.5 Pro data-file decryptor.
//!
//! Three deliberate deviations from FIPS 180-4, all of which change every digest:
//!
//! - the initial hash values are not the FIPS square-root constants but an ad-hoc table;
//! - the round function carries an extra `^ (s[4] >> 3)` term inside `temp1`;
//! - the feed-forward XORs each working variable with `0x123456789ABCDEF0` before adding.
//!
//! The round constants and the padding are stock. Callers consume the result as the **lowercase
//! hex string** - the AES key and IV are sliced out of the ASCII digits, not the raw digest bytes
//! - so [`digest`] returns exactly that.

use crate::rng::MsvcRand;

const SEQUENCE_LEN: usize = 16;
const MESSAGE_SCHEDULE_LEN: usize = 80;
const MESSAGE_BLOCK_SIZE: u64 = 1024;
const WORD_LEN: usize = 8;

/// Length of the hex digest [`digest`] produces.
pub const DIGEST_LEN: usize = 128;

/// Wolf's replacement for the FIPS initial hash values.
const H_PRIME: [u64; 8] = [
    0x123456789ABCDEF0,
    0xFEDCBA9876543210,
    0x0F1E2D3C4B5A6978,
    0x89ABCDEF01234567,
    0x13579BDF02468ACE,
    0xF0E1D2C3B4A59687,
    0x5A6B7C8D9E0F1A2B,
    0x1A2B3C4D5E6F7890,
];

/// The stock SHA-512 round constants.
#[rustfmt::skip]
const K: [u64; 80] = [
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
];

#[inline]
const fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

#[inline]
const fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
const fn big_sig0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
const fn big_sig1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
const fn sig0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
const fn sig1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// Hash `msg`, returning the eight state words.
///
/// Allocation-free: the message is padded on the fly rather than into a grown buffer.
#[must_use]
pub fn hash(msg: &[u8]) -> [u64; 8] {
    let len = msg.len() as u64;
    let bits = len * 8;
    // The block count the C++ computes, wraparound included: the `895 - bits` underflows for any
    // message whose tail leaves no room for the terminator plus the 128-bit length field, and the
    // modulo turns that back into the right padding.
    let blocks = (895u64.wrapping_sub(bits) % MESSAGE_BLOCK_SIZE + bits + 129) / MESSAGE_BLOCK_SIZE;

    let mut h = H_PRIME;
    let mut w = [0u64; MESSAGE_SCHEDULE_LEN];

    for block in 0..blocks {
        for (word, slot) in w.iter_mut().take(SEQUENCE_LEN).enumerate() {
            let base = (block as usize * SEQUENCE_LEN + word) * WORD_LEN;
            let mut chunk = 0u64;
            for byte in 0..WORD_LEN {
                let index = base + byte;
                chunk <<= 8;
                if index < msg.len() {
                    chunk |= u64::from(msg[index]);
                } else if index == msg.len() {
                    chunk |= 0x80;
                }
            }
            *slot = chunk;
        }

        // The trailing 128-bit length, written over the last two words of the last block.
        if block + 1 == blocks {
            w[SEQUENCE_LEN - 2] = 0;
            w[SEQUENCE_LEN - 1] = bits;
        }

        for j in SEQUENCE_LEN..MESSAGE_SCHEDULE_LEN {
            w[j] = w[j - 16]
                .wrapping_add(sig0(w[j - 15]))
                .wrapping_add(w[j - 7])
                .wrapping_add(sig1(w[j - 2]));
        }

        let mut s = h;
        for j in 0..MESSAGE_SCHEDULE_LEN {
            // The `^ (s[4] >> 3)` is WolfRPG's, not SHA-512's.
            let temp1 = s[7]
                .wrapping_add(big_sig1(s[4]))
                .wrapping_add((s[4] >> 3) ^ ch(s[4], s[5], s[6]))
                .wrapping_add(K[j])
                .wrapping_add(w[j]);
            let temp2 = big_sig0(s[0]).wrapping_add(maj(s[0], s[1], s[2]));

            s[7] = s[6];
            s[6] = s[5];
            s[5] = s[4];
            s[4] = s[3].wrapping_add(temp1);
            s[3] = s[2];
            s[2] = s[1];
            s[1] = s[0];
            s[0] = temp1.wrapping_add(temp2);
        }

        // The XOR before the add is WolfRPG's too.
        for (hi, si) in h.iter_mut().zip(s) {
            *hi = hi.wrapping_add(si ^ 0x123456789ABCDEF0);
        }
    }

    h
}

/// The lowercase hex rendering of a hash, which is what the AES key material is sliced from.
#[must_use]
pub fn digest(hash: &[u64; 8]) -> [u8; DIGEST_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut out = [0u8; DIGEST_LEN];
    for (word, chunk) in hash.iter().zip(out.as_chunks_mut::<16>().0) {
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte = HEX[((word >> (60 - i * 4)) & 0xF) as usize];
        }
    }
    out
}

/// The four-byte dynamic salt derived from a protected file's header.
///
/// Any zero is replaced with 1, because the salt is spliced into a C string and a NUL would
/// truncate it.
///
/// Returns `None` when `data` is too short for the header bytes it reads.
#[must_use]
pub fn calc_dyn_salt(data: &[u8]) -> Option<[u8; 4]> {
    if data.len() <= 0x10 {
        return None;
    }

    let d0 = data[7];
    let d1 = data[11];
    let d2 = data[13];

    let mut res = [
        ((u32::from(d0) + 2 * u32::from(d1)) % 0xF6) as u8,
        d2 ^ data[14],
        d0 ^ data[12],
        d0.wrapping_add(d2).wrapping_sub(d1),
    ];

    for b in &mut res {
        if *b == 0 {
            *b = 1;
        }
    }

    Some(res)
}

/// How many bytes of a Wolf 3.5 protected file get AES-encrypted.
///
/// Two `rand()` draws off a seed taken from the file's own header - and yes, the first draw is
/// only used for the comparison. That is what the code does.
#[must_use]
pub fn pro_v3_aes_size(header_byte_12: u8, total_len: usize) -> usize {
    let mut rng = MsvcRand::new(u32::from(header_byte_12));
    let mut aes_size = total_len.saturating_sub(20);

    if aes_size >= (rng.next() % 126 + 200) as usize {
        let new_size = (rng.next() % 126 + 200) as usize;
        if aes_size > new_size {
            aes_size = new_size;
        }
    }

    aes_size
}
