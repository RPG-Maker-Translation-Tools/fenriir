//! Compute Wolf 3.5 Pro's modified SHA-512 hash. Pass the words returned by
//! [`hash`] to [`digest`] for the lowercase hexadecimal bytes stored by Wolf.
//!
//! This module is a step of Fenriir's own file pipeline and is not designed for
//! standalone use, though you can still use it that way.
//! For whole files, use [`Decoded::load`](crate::rpg::coder::Decoded::load) and [`dxa::detect::open`](crate::dxa::detect::open).
//!
//! ```
//! use fenriir::crypt::sha512;
//!
//! let hex = sha512::digest(&sha512::hash(b"example"));
//! assert_eq!(hex.len(), 128);
//! assert!(hex.iter().all(u8::is_ascii_hexdigit));
//! ```

use crate::rng::MsvcRand;

const SEQUENCE_LEN: usize = 16;
const MESSAGE_SCHEDULE_LEN: usize = 80;
const MESSAGE_BLOCK_SIZE: u64 = 1024;
const WORD_LEN: usize = 8;

/// Length of the hex digest [`digest`] produces.
pub const DIGEST_LEN: usize = 128;

/// Wolf's replacement for the FIPS initial hash values.
const H_PRIME: [u64; 8] = [
    0x1234_5678_9ABC_DEF0,
    0xFEDC_BA98_7654_3210,
    0x0F1E_2D3C_4B5A_6978,
    0x89AB_CDEF_0123_4567,
    0x1357_9BDF_0246_8ACE,
    0xF0E1_D2C3_B4A5_9687,
    0x5A6B_7C8D_9E0F_1A2B,
    0x1A2B_3C4D_5E6F_7890,
];

/// The stock SHA-512 round constants.
#[rustfmt::skip]
const K: [u64; 80] = [
    0x428A_2F98_D728_AE22, 0x7137_4491_23EF_65CD, 0xB5C0_FBCF_EC4D_3B2F, 0xE9B5_DBA5_8189_DBBC,
    0x3956_C25B_F348_B538, 0x59F1_11F1_B605_D019, 0x923F_82A4_AF19_4F9B, 0xAB1C_5ED5_DA6D_8118,
    0xD807_AA98_A303_0242, 0x1283_5B01_4570_6FBE, 0x2431_85BE_4EE4_B28C, 0x550C_7DC3_D5FF_B4E2,
    0x72BE_5D74_F27B_896F, 0x80DE_B1FE_3B16_96B1, 0x9BDC_06A7_25C7_1235, 0xC19B_F174_CF69_2694,
    0xE49B_69C1_9EF1_4AD2, 0xEFBE_4786_384F_25E3, 0x0FC1_9DC6_8B8C_D5B5, 0x240C_A1CC_77AC_9C65,
    0x2DE9_2C6F_592B_0275, 0x4A74_84AA_6EA6_E483, 0x5CB0_A9DC_BD41_FBD4, 0x76F9_88DA_8311_53B5,
    0x983E_5152_EE66_DFAB, 0xA831_C66D_2DB4_3210, 0xB003_27C8_98FB_213F, 0xBF59_7FC7_BEEF_0EE4,
    0xC6E0_0BF3_3DA8_8FC2, 0xD5A7_9147_930A_A725, 0x06CA_6351_E003_826F, 0x1429_2967_0A0E_6E70,
    0x27B7_0A85_46D2_2FFC, 0x2E1B_2138_5C26_C926, 0x4D2C_6DFC_5AC4_2AED, 0x5338_0D13_9D95_B3DF,
    0x650A_7354_8BAF_63DE, 0x766A_0ABB_3C77_B2A8, 0x81C2_C92E_47ED_AEE6, 0x9272_2C85_1482_353B,
    0xA2BF_E8A1_4CF1_0364, 0xA81A_664B_BC42_3001, 0xC24B_8B70_D0F8_9791, 0xC76C_51A3_0654_BE30,
    0xD192_E819_D6EF_5218, 0xD699_0624_5565_A910, 0xF40E_3585_5771_202A, 0x106A_A070_32BB_D1B8,
    0x19A4_C116_B8D2_D0C8, 0x1E37_6C08_5141_AB53, 0x2748_774C_DF8E_EB99, 0x34B0_BCB5_E19B_48A8,
    0x391C_0CB3_C5C9_5A63, 0x4ED8_AA4A_E341_8ACB, 0x5B9C_CA4F_7763_E373, 0x682E_6FF3_D6B2_B8A3,
    0x748F_82EE_5DEF_B2FC, 0x78A5_636F_4317_2F60, 0x84C8_7814_A1F0_AB72, 0x8CC7_0208_1A64_39EC,
    0x90BE_FFFA_2363_1E28, 0xA450_6CEB_DE82_BDE9, 0xBEF9_A3F7_B2C6_7915, 0xC671_78F2_E372_532B,
    0xCA27_3ECE_EA26_619C, 0xD186_B8C7_21C0_C207, 0xEADA_7DD6_CDE0_EB1E, 0xF57D_4F7F_EE6E_D178,
    0x06F0_67AA_7217_6FBA, 0x0A63_7DC5_A2C8_98A6, 0x113F_9804_BEF9_0DAE, 0x1B71_0B35_131C_471B,
    0x28DB_77F5_2304_7D84, 0x32CA_AB7B_40C7_2493, 0x3C9E_BE0A_15C9_BEBC, 0x431D_67C4_9C10_0D4C,
    0x4CC5_D4BE_CB3E_42B6, 0x597F_299C_FC65_7E2A, 0x5FCB_6FAB_3AD6_FAEC, 0x6C44_198C_4A47_5817,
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
            *hi = hi.wrapping_add(si ^ 0x1234_5678_9ABC_DEF0);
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
