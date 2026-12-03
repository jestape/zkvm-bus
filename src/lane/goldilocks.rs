//! [`Goldilocks`]: lanes in `GF(p)`, `p = 2^64 − 2^32 + 1`, lazily reduced.
//!
//! # Lazy reduction
//!
//! A value modulo `p` is stored as any `u64` congruent to it, not
//! necessarily `< p`. Since `p < 2^64 < 2p`, each value has one or two
//! representatives:
//!
//! - `x`, if `x < p`: its canonical representative;
//! - also `x + p`, if that still fits in a `u64` (`x < 2^64 − p = 2^32 − 1`).
//!
//! In particular zero is `0` or `p`, and two `u64`s are the same value if
//! their canonical representatives ([`Lane::canonical`]) are equal.
//!
//! What this buys: addition and subtraction never compare with `p`. They
//! only correct the (rare) carry or borrow out of 64 bits, using
//! `2^64 = p + EPSILON`, i.e. `2^64 ≡ EPSILON (mod p)`. And every `u64` is a
//! valid lane, as [`Lane`] requires.

use super::Lane;

/// `2^64 mod p = 2^32 − 1`.
const EPSILON: u64 = 0xFFFF_FFFF;

/// Lanes in `GF(p)`, the Goldilocks prime `p = 2^64 − 2^32 + 1`, stored as
/// `u64` and lazily reduced (see the module docs). The field ZisK proves
/// over.
#[derive(Debug)]
pub struct Goldilocks;

impl Goldilocks {
    /// The Goldilocks prime `p = 2^64 − 2^32 + 1`.
    pub const P: u64 = 0xFFFF_FFFF_0000_0001;
}

impl Lane for Goldilocks {
    const ID: &'static str = "goldilocks";
    type Int = u64;

    const MAX_MULTIPLICITY: u64 = Self::P - 1;

    /// A representative of `a + b (mod p)`.
    ///
    /// Without a carry, `a + b` fits and is the result. With one, the true
    /// sum is `s + 2^64 ≡ s + EPSILON`. Adding `EPSILON` can carry once
    /// more, giving `s' + 2^64 ≡ s' + EPSILON` again; but then
    /// `s' < EPSILON`, so the second correction cannot carry.
    #[inline]
    fn add(a: u64, b: u64) -> u64 {
        let (s, carry) = a.overflowing_add(b);
        if !carry {
            return s;
        }
        let (s, carry) = s.overflowing_add(EPSILON);
        if !carry {
            return s;
        }
        s + EPSILON
    }

    /// A representative of `a − b (mod p)`.
    ///
    /// Without a borrow, `a − b` is the result. With one, the true
    /// difference is `d − 2^64 ≡ d − EPSILON`. Subtracting `EPSILON` can
    /// borrow once more, giving `d' − 2^64 ≡ d' − EPSILON` again; but then
    /// `d' > 2^64 − EPSILON`, so the second correction cannot borrow.
    #[inline]
    fn sub(a: u64, b: u64) -> u64 {
        let (d, borrow) = a.overflowing_sub(b);
        if !borrow {
            return d;
        }
        let (d, borrow) = d.overflowing_sub(EPSILON);
        if !borrow {
            return d;
        }
        d - EPSILON
    }

    /// The representative in `[0, p)`. One subtraction is enough because
    /// `2^64 < 2p`.
    #[inline]
    fn canonical(x: u64) -> u64 {
        if x >= Self::P { x - Self::P } else { x }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = Goldilocks::P;

    /// `x mod p` with 128-bit arithmetic: the reference.
    fn modp(x: i128) -> u64 {
        u64::try_from(x.rem_euclid(i128::from(P))).unwrap()
    }

    fn canonical(x: u64) -> u64 {
        <Goldilocks as Lane>::canonical(x)
    }

    fn add(a: u64, b: u64) -> u64 {
        canonical(<Goldilocks as Lane>::add(a, b))
    }

    fn sub(a: u64, b: u64) -> u64 {
        canonical(<Goldilocks as Lane>::sub(a, b))
    }

    /// Values around every boundary the arithmetic depends on: 0, `EPSILON`,
    /// `2^63`, `p` and `2^64`.
    const EDGE: [u64; 13] = [
        0,
        1,
        2,
        EPSILON - 1,
        EPSILON,
        EPSILON + 1,
        1 << 63,
        P - 2,
        P - 1,
        P,
        P + 1,
        u64::MAX - 1,
        u64::MAX,
    ];

    #[test]
    fn add_and_sub_match_modular_arithmetic_on_edge_values() {
        for a in EDGE {
            for b in EDGE {
                let (ia, ib) = (i128::from(a), i128::from(b));
                assert_eq!(add(a, b), modp(ia + ib), "{a:#x} + {b:#x}");
                assert_eq!(sub(a, b), modp(ia - ib), "{a:#x} - {b:#x}");
                let back = <Goldilocks as Lane>::sub(<Goldilocks as Lane>::add(a, b), b);
                assert_eq!(canonical(back), canonical(a), "{a:#x} + {b:#x} - {b:#x}");
            }
        }
    }

    /// Zero is `0` or `p`; a value below `2^32 − 1` has a second
    /// representative, itself plus `p`.
    #[test]
    fn representatives() {
        assert_eq!(canonical(P - 1), P - 1);
        assert_eq!(canonical(P), 0);
        assert_eq!(canonical(P + 1), 1);
        assert_eq!(canonical(u64::MAX), EPSILON - 1);
    }

    proptest::proptest! {
        #[test]
        #[cfg_attr(miri, ignore = "too slow under Miri")]
        fn add_and_sub_match_modular_arithmetic(a: u64, b: u64) {
            let (ia, ib) = (i128::from(a), i128::from(b));
            proptest::prop_assert_eq!(add(a, b), modp(ia + ib));
            proptest::prop_assert_eq!(sub(a, b), modp(ia - ib));
            proptest::prop_assert_eq!(canonical(a), modp(ia));
        }
    }
}
