//! The program every zkVM's guest runs to test and benchmark zkvm-bus,
//! independent of the zkVM. A guest only reads `(command, pair, n)`, calls
//! [`run`], and commits the digest it returns (if any) as its public output:
//!
//! - `(CHECK, _, _)`: every pair against its reference vector; panics (so
//!   the execution fails) on the first that differs.
//! - `(DIGEST, pair, n)`: every operation of pair number `pair` with `n`
//!   entries ([`bus_digest`]); returns a digest of the results.
//! - `(EXPANDERS, _, _)`: both expanders on inputs of every length that
//!   matters ([`expanders_digest`]); returns a digest of their outputs.
//! - `(BLAKE3_TOO_LONG, _, _)`: [`Blake3`] on a 65-byte input; must panic.
//! - `(PROVE, pair, n)`: `n` proves on the bus of pair number `pair`.
//! - `(MERGE, pair, n)`: `n` merges of a bus of pair number `pair`.
//!
//! The digests are compared with the same functions run natively, so a zkVM
//! must give exactly what the host gives.
//!
//! A pair is a preset with an expander, numbered in the order of
//! `for_each_pair!` ([`pairs`]).

use zkvm_bus::{Blake3, Bus, Expander, Goldilocks, Keccak, Lane, Z2_16, Z2_32, Z2_64};

include!("../../../tests/common/pairs.rs");

/// Check every pair against its reference vector.
pub const CHECK: u8 = 0;
/// `n` proves on one pair's bus.
pub const PROVE: u8 = 1;
/// `n` merges on one pair's bus.
pub const MERGE: u8 = 2;
/// Every operation of one pair's bus, with `n` entries: [`bus_digest`].
pub const DIGEST: u8 = 3;
/// Both expanders on inputs of every length that matters: [`expanders_digest`].
pub const EXPANDERS: u8 = 4;
/// [`Blake3`] on an input longer than it accepts: must panic.
pub const BLAKE3_TOO_LONG: u8 = 5;

/// A preset with an expander.
#[derive(Clone, Copy, Debug)]
pub struct Pair {
    /// Its number in [`run`]'s commands.
    pub index: u8,
    pub name: &'static str,
    /// Bytes of its bus's encoding.
    pub bytes: usize,
}

/// Every pair, in the order [`run`] numbers them.
#[must_use]
pub fn pairs() -> Vec<Pair> {
    let mut pairs = Vec::new();
    macro_rules! push {
        ($name:ident, $lane:ty, $n:expr, $expander:ty, $vector:literal) => {
            pairs.push(Pair {
                index: u8::try_from(pairs.len()).unwrap(),
                name: stringify!($name),
                bytes: Bus::<$lane, $n, $expander>::BYTES,
            });
        };
    }
    for_each_pair!(push);
    pairs
}

/// Runs one command (see the crate docs). Returns the digest the guest
/// commits, for the commands that have one.
///
/// # Panics
///
/// If a check fails, on [`BLAKE3_TOO_LONG`], or if `command` is unknown.
#[must_use]
#[expect(
    unused_assignments,
    reason = "the count after the last pair is not read"
)]
pub fn run(command: u8, pair: u8, n: u64) -> Option<[u8; 32]> {
    match command {
        EXPANDERS => return Some(expanders_digest()),
        BLAKE3_TOO_LONG => Blake3::expand(&[0; 65], 1, |_| {}),
        CHECK | PROVE | MERGE | DIGEST => {}
        _ => panic!("unknown command {command}"),
    }
    let mut digest = None;
    let mut index = 0;
    macro_rules! run {
        ($name:ident, $lane:ty, $n:expr, $expander:ty, $vector:literal) => {
            match command {
                CHECK => assert_eq!(
                    reference::<$lane, $n, $expander>(),
                    $vector,
                    stringify!($name)
                ),
                PROVE if index == pair => prove::<$lane, $n, $expander>(n),
                MERGE if index == pair => merge::<$lane, $n, $expander>(n),
                DIGEST if index == pair => digest = Some(bus_digest::<$lane, $n, $expander>(n)),
                _ => {}
            }
            index += 1;
        };
    }
    for_each_pair!(run);
    digest
}

/// Every operation of a bus, with `n` entries, checked where the result is
/// known and digested where it must match the host:
///
/// - a producer proves entries `0..n` and a consumer assumes them in reverse
///   order; merged either way round, the totals are equal and zero;
/// - the producer alone is not zero (if `n > 0`), and rejects a bus of the
///   wrong length;
/// - returns `keccak256` of the producer's encoding.
///
/// # Panics
///
/// If a check fails.
#[must_use]
pub fn bus_digest<L: Lane, const N: usize, E: Expander>(n: u64) -> [u8; 32] {
    let mut producer = Bus::<L, N, E>::new();
    for i in 0..n {
        producer.prove(&entry(i));
    }
    let mut consumer = Bus::<L, N, E>::new();
    for i in (0..n).rev() {
        consumer.assume(&entry(i));
    }

    let mut one_way = producer.clone();
    one_way.merge(consumer.to_bytes()).unwrap();
    let mut other_way = consumer.clone();
    other_way.merge(producer.to_bytes()).unwrap();
    assert!(one_way == other_way, "merge is commutative");
    assert!(one_way.is_zero(), "what is proven and assumed balances");
    assert!(
        n == 0 || !producer.is_zero(),
        "what is only proven does not"
    );
    assert!(
        producer.merge(&[0; 8]).is_err(),
        "a bus of the wrong length"
    );

    keccak256(producer.to_bytes())
}

/// Both expanders on inputs of every length that matters, past their first
/// output block: [`Blake3`] on every length it accepts (0 to 64 bytes),
/// [`Keccak`] around its first two block boundaries (136 bytes). Returns
/// `keccak256` of all their outputs.
#[must_use]
pub fn expanders_digest() -> [u8; 32] {
    let input: Vec<u8> = (0..300_u32).map(|i| (i * 7 + 3) as u8).collect();
    let mut outputs = Vec::new();
    let mut collect = |words: &[u64]| outputs.extend(words.iter().flat_map(|w| w.to_le_bytes()));
    for len in 0..=64 {
        // 9 words: past the first compression (8 words).
        Blake3::expand(&input[..len], 9, &mut collect);
    }
    for len in [0, 1, 135, 136, 137, 271, 272, 273] {
        // 18 words: past the first squeeze (17 words).
        Keccak::expand(&input[..len], 18, &mut collect);
    }
    keccak256(&outputs)
}

/// `keccak256(bytes)`: the first 32 bytes of the [`Keccak`] expander.
fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    let mut done = 0;
    Keccak::expand(bytes, 4, |words| {
        for word in words {
            digest[done..done + 8].copy_from_slice(&word.to_le_bytes());
            done += 8;
        }
    });
    digest
}

/// `n` proves of different entries.
fn prove<L: Lane, const N: usize, E: Expander>(n: u64) {
    let mut bus = Bus::<L, N, E>::new();
    for i in 0..n {
        bus.prove(&entry(i));
    }
    core::hint::black_box(&bus);
}

/// `n` merges of a bus that proves one entry.
fn merge<L: Lane, const N: usize, E: Expander>(n: u64) {
    let mut one = Bus::<L, N, E>::new();
    one.prove(&entry(0));
    let mut total = Bus::<L, N, E>::new();
    for _ in 0..n {
        total.merge(one.to_bytes()).unwrap();
    }
    core::hint::black_box(&total);
}
