//! Lanes in `Z_{2^k}`: the integers modulo a power of two, the lanes of
//! LtHash (Lewi, Kim, Maykov, Weis, "Securing Update Propagation with
//! Homomorphic Hashing", 2019).
//!
//! A word holds `64 / k` lanes. `u16` and `u32` lanes are added all at once
//! within the word (SWAR, see [`swar_add`]); `u64` lanes are plain
//! wrapping arithmetic.

use super::Lane;

/// Lanes in `Z_{2^16}`, stored as `u16`, four per word: the lanes of
/// LtHash16.
#[derive(Debug)]
pub struct Z2_16;

impl Lane for Z2_16 {
    const ID: &'static str = "z2^16";
    type Int = u16;
    const MAX_MULTIPLICITY: u64 = (1 << 16) - 1;

    #[inline]
    fn add(a: u64, b: u64) -> u64 {
        swar_add(a, b, 0x8000_8000_8000_8000)
    }

    #[inline]
    fn sub(a: u64, b: u64) -> u64 {
        swar_sub(a, b, 0x8000_8000_8000_8000)
    }
}

/// Lanes in `Z_{2^32}`, stored as `u32`, two per word: the lanes of
/// LtHash32.
#[derive(Debug)]
pub struct Z2_32;

impl Lane for Z2_32 {
    const ID: &'static str = "z2^32";
    type Int = u32;
    const MAX_MULTIPLICITY: u64 = (1 << 32) - 1;

    #[inline]
    fn add(a: u64, b: u64) -> u64 {
        swar_add(a, b, 0x8000_0000_8000_0000)
    }

    #[inline]
    fn sub(a: u64, b: u64) -> u64 {
        swar_sub(a, b, 0x8000_0000_8000_0000)
    }
}

/// Lanes in `Z_{2^64}`, stored as `u64`, one per word: the lanes of
/// LtHash64, which is not a standard parameter set (folly only defines 16-,
/// 20- and 32-bit lanes).
#[derive(Debug)]
pub struct Z2_64;

impl Lane for Z2_64 {
    const ID: &'static str = "z2^64";
    type Int = u64;
    const MAX_MULTIPLICITY: u64 = u64::MAX;

    #[inline]
    fn add(a: u64, b: u64) -> u64 {
        a.wrapping_add(b)
    }

    #[inline]
    fn sub(a: u64, b: u64) -> u64 {
        a.wrapping_sub(b)
    }
}

/// Lane-wise `a + b` on a word whose lanes have their top bits at `high`
/// (SWAR): the other bits are added with the top bits cleared, so no carry
/// crosses into the next lane; the top bits are then the XOR of both
/// operands' top bits and that carry.
#[inline]
fn swar_add(a: u64, b: u64, high: u64) -> u64 {
    ((a & !high) + (b & !high)) ^ ((a ^ b) & high)
}

/// Lane-wise `a − b`, like [`swar_add`]: each lane of `a` gets its top bit
/// set, so no borrow crosses into the next lane; the top bits are then fixed
/// with the XOR of both operands' top bits.
#[inline]
fn swar_sub(a: u64, b: u64, high: u64) -> u64 {
    ((a | high) - (b & !high)) ^ ((a ^ !b) & high)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits<L: Lane>() -> u32 {
        u32::try_from(8 * size_of::<L::Int>()).unwrap()
    }

    fn mask(bits: u32) -> u64 {
        u64::MAX >> (64 - bits)
    }

    fn lane(word: u64, i: u32, bits: u32) -> u64 {
        (word >> (i * bits)) & mask(bits)
    }

    /// `L::add` and `L::sub` against lane-by-lane arithmetic modulo 2^bits.
    fn check<L: Lane>(a: u64, b: u64) {
        let bits = bits::<L>();
        for i in 0..64 / bits {
            let (x, y) = (lane(a, i, bits), lane(b, i, bits));
            let sum = x.wrapping_add(y) & mask(bits);
            let diff = x.wrapping_sub(y) & mask(bits);
            assert_eq!(lane(L::add(a, b), i, bits), sum, "{a:016x} + {b:016x}");
            assert_eq!(lane(L::sub(a, b), i, bits), diff, "{a:016x} - {b:016x}");
        }
    }

    /// Every pair of words whose lanes take the values around each carry
    /// boundary (0, the top bit, the maximum), each lane position taking
    /// each value.
    fn check_edges<L: Lane>() {
        let bits = bits::<L>();
        let (top, max) = (1 << (bits - 1), mask(bits));
        let edge = [0, 1, top - 1, top, top + 1, max - 1, max];
        let words: [u64; 64] = core::array::from_fn(|i| {
            (0..64 / bits).fold(0, |w, k| {
                w | (edge[(i + 3 * k as usize) % edge.len()] << (k * bits))
            })
        });
        for a in words {
            for b in words {
                check::<L>(a, b);
            }
        }
    }

    #[test]
    fn lanes_match_lane_by_lane_arithmetic_on_edge_values() {
        check_edges::<Z2_16>();
        check_edges::<Z2_32>();
        check_edges::<Z2_64>();
    }

    proptest::proptest! {
        #[test]
        #[cfg_attr(miri, ignore = "too slow under Miri")]
        fn lanes_match_lane_by_lane_arithmetic(a: u64, b: u64) {
            check::<Z2_16>(a, b);
            check::<Z2_32>(a, b);
            check::<Z2_64>(a, b);
        }
    }
}
