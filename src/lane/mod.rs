//! Lanes: the coordinates of a bus, their type and their arithmetic.
//!
//! - [`Goldilocks`]: lanes in `GF(p)`.
//! - [`Z2_16`], [`Z2_32`], [`Z2_64`]: lanes in `Z_{2^k}`, the binary ones.

mod binary;
mod goldilocks;

pub use binary::{Z2_16, Z2_32, Z2_64};
pub use goldilocks::Goldilocks;

/// A lane type: what each coordinate of a bus is, and how it is added.
///
/// Lanes are stored as [`Lane::Int`], but the arithmetic works on whole `u64`
/// words of `8 / size_of::<Int>()` lanes, which keeps the zkVM's 64-bit
/// instructions busy (SWAR for `u16` and `u32` lanes).
///
/// Every bit pattern must be a valid lane, so that any byte string of the
/// right length decodes and any expanded word can be added as it is.
pub trait Lane {
    /// Identifies the lane type; part of the domain the entries are expanded
    /// with.
    const ID: &'static str;

    /// The integer each lane is stored in: `u16`, `u32` or `u64`.
    type Int: LaneInt;

    /// One less than the additive order of a lane: an entry proven once and
    /// assumed `MAX_MULTIPLICITY + 2` times balances. A bus is sound only
    /// while no entry is proven or assumed, net, more times than this.
    const MAX_MULTIPLICITY: u64;

    /// `a + b` for every lane of a word.
    fn add(a: u64, b: u64) -> u64;

    /// `a − b` for every lane of a word.
    fn sub(a: u64, b: u64) -> u64;

    /// The canonical form of a word: equal lanes give equal words, and zero
    /// lanes give `0`. The identity, unless a lane value has more than one
    /// representative (e.g. [`Goldilocks`]'s lazy reduction).
    #[inline]
    #[must_use]
    fn canonical(x: u64) -> u64 {
        x
    }
}

/// An integer a lane can be stored in: `u16`, `u32` or `u64`. Not exported,
/// so nothing else can implement it. They have no padding and every bit
/// pattern valid, which is what lets a bus see its lanes as `u64` words and
/// as bytes.
pub trait LaneInt: Copy + Default {}

impl LaneInt for u16 {}
impl LaneInt for u32 {}
impl LaneInt for u64 {}
