//! The bus: an LtHash-style sum `Σ ±h(entry)`, all in one place.

use core::fmt;
use core::marker::PhantomData;

use crate::{Expander, Lane};

#[cfg(target_endian = "big")]
compile_error!("zkvm-bus: a bus keeps its lanes in little-endian form");

/// Tag at the start of every expanded input: this construction and its
/// version.
const TAG: &[u8] = b"zkvm-bus/xof/v1";

/// Room for an expanded input (see [`expansion_input`]): one Blake3 block.
const MAX_INPUT: usize = 64;

/// A multiset bus: `N` lanes of type `L`, entries expanded with `E`.
///
/// - **Sum.** The lanes, added lane by lane ([`Lane`]).
/// - **Hash into it.** `h(entry)` is the first [`Bus::BYTES`] bytes of
///   `E::expand(domain ‖ entry)`, where the domain is a versioned tag, the
///   lane type's ID and `N`. Combined as the expander produces it, so
///   `h(entry)` is never held in full.
/// - **Encoding.** The lanes as little-endian integers.
///
/// Only buses with the same `L`, `N` and `E` can be combined. Security
/// depends on both `L` and `N`: use a preset (see the crate docs) unless you
/// have analysed your own.
pub struct Bus<L: Lane, const N: usize, E: Expander> {
    lanes: Lanes<L::Int, N>,
    _types: PhantomData<fn() -> (L, E)>,
}

/// The lanes, aligned to 8 bytes so that they can also be seen as `u64`
/// words (see [`Bus::words`]).
#[repr(C, align(8))]
struct Lanes<T, const N: usize>([T; N]);

impl<L: Lane, const N: usize, E: Expander> Bus<L, N, E> {
    /// Bytes of the encoding ([`Bus::to_bytes`]).
    pub const BYTES: usize = N * size_of::<L::Int>();

    /// `u64` words the lanes fill. Fails to compile if they do not fill a
    /// whole number of words (e.g. an odd number of `u32` lanes).
    const WORDS: usize = {
        assert!(
            Self::BYTES.is_multiple_of(8),
            "the lanes must fill whole u64 words"
        );
        Self::BYTES / 8
    };

    /// A new, empty bus.
    #[must_use]
    pub fn new() -> Self {
        Self {
            lanes: Lanes([L::Int::default(); N]),
            _types: PhantomData,
        }
    }

    /// Put `entry` on the bus (`+h(entry)`). Called by whoever **produces**
    /// the data: someone else must assume it.
    pub fn prove(&mut self, entry: &[u8; 32]) {
        self.add_hash(entry, L::add);
    }

    /// Take `entry` off the bus (`−h(entry)`). Called by whoever **consumes**
    /// the data: someone else must have proven it.
    pub fn assume(&mut self, entry: &[u8; 32]) {
        self.add_hash(entry, L::sub);
    }

    /// Add the bus of another proof, given in the encoding of
    /// [`Bus::to_bytes`]. Commutative and associative.
    ///
    /// # Errors
    ///
    /// [`BusError::Length`] if `other` is not [`Bus::BYTES`] long; the bus is
    /// left unchanged. Any byte string of that length is a valid bus.
    pub fn merge(&mut self, other: &[u8]) -> Result<(), BusError> {
        if other.len() != Self::BYTES {
            return Err(BusError::Length {
                expected: Self::BYTES,
                actual: other.len(),
            });
        }
        let (others, _) = other.as_chunks::<8>();
        for (word, other) in self.words_mut().iter_mut().zip(others) {
            *word = L::add(*word, u64::from_le_bytes(*other));
        }
        Ok(())
    }

    /// Whether everything that was proven was assumed, and nothing else. Only
    /// meaningful once every bus taking part has been combined.
    pub fn is_zero(&self) -> bool {
        self.words().iter().all(|&word| L::canonical(word) == 0)
    }

    /// The encoding of the bus, [`Bus::BYTES`] bytes, without copying. How it
    /// is committed to (a digest, further aggregation…) is up to the caller.
    ///
    /// A bus can have more than one encoding (see [`Lane::canonical`]):
    /// compare buses with `==`, not by their bytes.
    pub fn to_bytes(&self) -> &[u8] {
        // SAFETY: the lanes are `BYTES` initialized bytes with no padding
        // (`LaneInt` is only `u16`, `u32` or `u64`), `u8` has no alignment
        // requirement, and the lifetime is tied to `self`. On a
        // little-endian target these bytes are the encoding.
        unsafe { core::slice::from_raw_parts(self.lanes.0.as_ptr().cast::<u8>(), Self::BYTES) }
    }

    /// The lanes as `u64` words, what [`Lane`]'s arithmetic works on.
    fn words(&self) -> &[u64] {
        // SAFETY: `Lanes` is aligned to 8, its lanes are `8 * WORDS`
        // initialized bytes with no padding, every bit pattern is a valid
        // `u64`, and the lifetime is tied to `self`.
        unsafe { core::slice::from_raw_parts(self.lanes.0.as_ptr().cast::<u64>(), Self::WORDS) }
    }

    /// [`Bus::words`], mutably.
    fn words_mut(&mut self) -> &mut [u64] {
        // SAFETY: as in `words`; the borrow of `self` is exclusive, and any
        // `u64` written leaves valid lanes (every bit pattern of `u16`,
        // `u32` and `u64` is valid).
        unsafe {
            core::slice::from_raw_parts_mut(self.lanes.0.as_mut_ptr().cast::<u64>(), Self::WORDS)
        }
    }

    /// `words[i] = op(words[i], h(entry)[i])` for every word.
    fn add_hash(&mut self, entry: &[u8; 32], op: impl Fn(u64, u64) -> u64) {
        let mut buffer = [0; MAX_INPUT];
        let input = expansion_input::<L, N>(entry, &mut buffer);
        let words = self.words_mut();
        let mut done = 0;
        E::expand(input, Self::WORDS, |hash| {
            for (word, &h) in words[done..done + hash.len()].iter_mut().zip(hash) {
                *word = op(*word, h);
            }
            done += hash.len();
        });
    }
}

/// What is expanded to hash `entry`, written into `buffer`:
///
/// ```text
/// "zkvm-bus/xof/v1" ‖ len(L::ID) as u8 ‖ L::ID ‖ N as u32 (little-endian) ‖ entry
/// ```
///
/// Everything before the entry is the domain: it identifies the construction
/// and the bus (lane type and number of lanes), so no other use of the
/// expander and no other bus shares its inputs.
fn expansion_input<'a, L: Lane, const N: usize>(
    entry: &[u8; 32],
    buffer: &'a mut [u8; MAX_INPUT],
) -> &'a [u8] {
    const {
        assert!(
            TAG.len() + 1 + L::ID.len() + 4 + 32 <= MAX_INPUT,
            "Lane::ID is too long"
        );
        assert!(N <= u32::MAX as usize, "too many lanes");
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "bounded by the asserts above"
    )]
    let (id_len, n) = (L::ID.len() as u8, N as u32);

    let mut len = 0;
    let mut push = |bytes: &[u8]| {
        buffer[len..len + bytes.len()].copy_from_slice(bytes);
        len += bytes.len();
    };
    push(TAG);
    push(&[id_len]);
    push(L::ID.as_bytes());
    push(&n.to_le_bytes());
    push(entry);
    &buffer[..len]
}

impl<L: Lane, const N: usize, E: Expander> Default for Bus<L, N, E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: Lane, const N: usize, E: Expander> Clone for Bus<L, N, E> {
    fn clone(&self) -> Self {
        Self {
            lanes: Lanes(self.lanes.0),
            _types: PhantomData,
        }
    }
}

impl<L: Lane, const N: usize, E: Expander> PartialEq for Bus<L, N, E> {
    fn eq(&self, other: &Self) -> bool {
        self.words()
            .iter()
            .zip(other.words())
            .all(|(&a, &b)| L::canonical(a) == L::canonical(b))
    }
}

impl<L: Lane, const N: usize, E: Expander> Eq for Bus<L, N, E> {}

impl<L: Lane, const N: usize, E: Expander> fmt::Debug for Bus<L, N, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bus<{}, {N}, {}>", L::ID, E::ID)
    }
}

/// Why [`Bus::merge`] rejected a bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BusError {
    /// The bytes are not [`Bus::BYTES`] long.
    #[error("bus encoding must be {expected} bytes, got {actual}")]
    Length { expected: usize, actual: usize },
}

#[cfg(test)]
mod tests {
    use super::{Bus, MAX_INPUT, expansion_input};
    use crate::{Blake3, Expander, Goldilocks, Keccak, LtHash32};

    /// Five Goldilocks lanes: one Blake3 compression per entry, fast enough
    /// for Miri, and five words is a partial block of the expansion (8 words).
    type Small = Bus<Goldilocks, 5, Blake3>;

    /// `prove`, `assume` and `merge` through the `u64` view (the `unsafe`
    /// casts, also run under Miri): proving and assuming the same entries,
    /// in different buses and orders, balances; one alone does not.
    #[test]
    fn prove_assume_and_merge_balance() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut producer = Small::new();
        producer.prove(&a);
        producer.prove(&b);
        let mut consumer = Small::new();
        consumer.assume(&b);
        consumer.assume(&a);
        assert!(!producer.is_zero() && !consumer.is_zero());

        let mut total = Small::new();
        total.merge(producer.to_bytes()).unwrap();
        assert!(!total.is_zero());
        total.merge(consumer.to_bytes()).unwrap();
        assert!(total.is_zero());
    }

    /// When `N` is not a multiple of the expander's block, the lanes are the
    /// first `N` words of the expansion: the last, partial block lands too.
    #[test]
    fn a_partial_last_block_fills_the_last_lanes() {
        let entry = [7; 32];
        let mut bus = Small::new();
        bus.prove(&entry);

        let mut buffer = [0; MAX_INPUT];
        let input = expansion_input::<Goldilocks, 5>(&entry, &mut buffer);
        let mut expected = [0; 5];
        let mut done = 0;
        Blake3::expand(input, 5, |words| {
            expected[done..done + words.len()].copy_from_slice(words);
            done += words.len();
        });
        assert_eq!(done, 5);
        assert_eq!(bus.words(), expected);
    }

    /// Equality compares values, not representatives: a lane `x` and a lane
    /// `x + p` are the same element of the bus.
    #[test]
    fn equality_ignores_the_representative() {
        let (mut x, mut y) = (Small::new(), Small::new());
        x.lanes.0[3] = 7;
        y.lanes.0[3] = 7 + Goldilocks::P;
        assert_eq!(x, y);
        assert_ne!(x.to_bytes(), y.to_bytes());
        y.lanes.0[3] = 8;
        assert_ne!(x, y);
    }

    /// The three views of the lanes agree (the `unsafe` casts, also run under
    /// Miri): two `u32` lanes make one word, the first in its low half, and
    /// the bytes are the lanes in little-endian order.
    #[test]
    fn lanes_words_and_bytes_agree() {
        let mut bus = LtHash32::<Keccak>::new();
        bus.lanes.0[2] = 0x1111_1111;
        bus.lanes.0[3] = 0x2222_2222;
        assert_eq!(bus.words()[1], 0x2222_2222_1111_1111);
        assert_eq!(
            bus.to_bytes()[8..16],
            [0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 0x22]
        );
        bus.words_mut()[1] = 0xaaaa_aaaa_bbbb_bbbb;
        assert_eq!((bus.lanes.0[2], bus.lanes.0[3]), (0xbbbb_bbbb, 0xaaaa_aaaa));
    }
}
