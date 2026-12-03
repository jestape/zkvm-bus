//! A multiset bus between proofs.
//!
//! Each proof puts entries on the bus with [`Bus::prove`] or takes them off
//! with [`Bus::assume`]. The buses of several proofs are combined with
//! [`Bus::merge`], in any order and any grouping. Once every bus taking part
//! has been combined, [`Bus::is_zero`] holds if and only if every entry that
//! was proven was assumed exactly as many times (up to collisions, which are
//! computationally infeasible).
//!
//! Entries are 32-byte hashes computed by the caller. The bus interprets
//! nothing: the hash must be collision resistant and must cover the whole
//! meaning of the entry (domain, type, fields). Two entries with the same
//! hash are the same entry.
//!
//! A bus is `Bus<L, N, E>`, an LtHash-style sum `Σ ±h(entry)`:
//! - `L`, `N`: the sum is `N` lanes of type `L` (a [`Lane`]), added lane by
//!   lane.
//! - `E`: the [`Expander`] that hashes each entry into `N` lanes:
//!   [`Blake3`] or [`Keccak`], each with ZisK's precompile inside the zkVM
//!   and software elsewhere, with exactly the same output.
//!
//! Use a preset, which names known parameters:
//!
//! | Preset | Lanes | Bytes | Security |
//! |---|---|---|---|
//! | [`LtHashGoldilocks`] | 368 in `GF(p)` | 2944 | prime modulus: two-bit lifting does not apply; no published estimate |
//! | [`LtHash16`] | 1024 in `Z_{2^16}` | 2048 | **broken**: 2^83 (ePrint 2026/2083) |
//! | [`LtHash32`] | 1024 in `Z_{2^32}` | 4096 | 2^163.6 (ePrint 2026/2083) |
//! | [`LtHash64`] | 1024 in `Z_{2^64}` | 8192 | non-standard, no published analysis |
//!
//! [`LtHashGoldilocks`] is the one to use: the cheapest of those not known to
//! be broken, and the same group ZisK uses to aggregate its own instances.
//! The others are here for comparison.
//!
//! # Example
//!
//! A producer and two consumers, each with its own bus (in practice, each in
//! its own proof); an aggregator merges their encodings in any order:
//!
//! ```
//! use zkvm_bus::{Blake3, LtHashGoldilocks};
//!
//! type MyBus = LtHashGoldilocks<Blake3>;
//!
//! // Entries: collision-resistant 32-byte digests of what is exchanged,
//! // covering its whole meaning (domain, kind, fields).
//! let (a, b) = ([0xaa; 32], [0xbb; 32]);
//!
//! let mut producer = MyBus::new();
//! producer.prove(&a);
//! producer.prove(&b);
//!
//! let mut consumer_a = MyBus::new();
//! consumer_a.assume(&a);
//! let mut consumer_b = MyBus::new();
//! consumer_b.assume(&b);
//!
//! let mut total = MyBus::new();
//! total.merge(consumer_b.to_bytes())?;
//! assert!(!total.is_zero()); // not everything has been combined yet
//! total.merge(producer.to_bytes())?;
//! total.merge(consumer_a.to_bytes())?;
//! assert!(total.is_zero()); // everything proven was assumed, once
//! # Ok::<(), zkvm_bus::BusError>(())
//! ```
#![no_std]

mod bus;
mod expander;
mod lane;

pub use bus::{Bus, BusError};
pub use expander::{Blake3, Expander, Keccak};
pub use lane::{Goldilocks, Lane, Z2_16, Z2_32, Z2_64};

/// LtHash over the Goldilocks field: 368 lanes in `GF(p)`. 368 is the lattice
/// size ZisK itself uses to aggregate its instances (`latticeSize`). The
/// LtHash construction with a prime modulus, so the two-bit lifting attack
/// (ePrint 2026/2083), which needs a power of two, does not apply.
///
/// An entry costs 46 Blake3 compressions or 22 Keccak permutations.
pub type LtHashGoldilocks<E> = Bus<Goldilocks, 368, E>;

/// LtHash16: 1024 lanes in `Z_{2^16}`. **Not secure** (2^83, ePrint
/// 2026/2083); and an entry proven once and assumed 65,537 times balances.
///
/// An entry costs 32 Blake3 compressions or 16 Keccak permutations.
pub type LtHash16<E> = Bus<Z2_16, 1024, E>;

/// LtHash32: 1024 lanes in `Z_{2^32}`, folly's `LtHash32_1024`.
///
/// An entry costs 64 Blake3 compressions or 31 Keccak permutations.
pub type LtHash32<E> = Bus<Z2_32, 1024, E>;

/// LtHash64: 1024 lanes in `Z_{2^64}`. **Non-standard**, with no published
/// security analysis.
///
/// An entry costs 128 Blake3 compressions or 61 Keccak permutations.
pub type LtHash64<E> = Bus<Z2_64, 1024, E>;
