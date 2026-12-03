//! The tests and benchmarks of zkvm-bus inside a zkVM, for any zkVM. Each
//! zkVM has a guest that runs [`zkvm_bus_program::run`] and commits its
//! digest, and a host that implements [`Zkvm`]. Its tests call
//! [`check_panics`], [`check_reference_vectors`] and
//! [`check_against_native`]; its benchmark, [`cost_table`].
//!
//! Everything is execution only: whether the zkVM can prove these runs is
//! not tested here.

use std::fmt::Debug;

use zkvm_bus_program::{
    BLAKE3_TOO_LONG, CHECK, DIGEST, EXPANDERS, MERGE, PROVE, expanders_digest, pairs,
};

/// A zkVM that runs the guest program (execution only, nothing is proven).
pub trait Zkvm {
    /// Its name, for messages and tables.
    const NAME: &'static str;

    /// Why a run failed.
    type Error: Debug;

    /// Runs the guest with `(command, pair, n)`.
    ///
    /// # Errors
    ///
    /// The execution failed, in particular when the guest panicked.
    fn run(&self, command: u8, pair: u8, n: u64) -> Result<Run, Self::Error>;
}

/// What a run measured.
#[derive(Clone, Copy, Debug)]
pub struct Run {
    /// Executed instructions (a precompile counts as one).
    pub steps: u64,
    /// The zkVM's own cost model, if it has one (e.g. ZisK's cost units,
    /// which weigh each precompile by its price).
    pub cost: Option<u64>,
    /// The first 32 bytes of the guest's public output: the digest it
    /// committed, for the commands that have one.
    pub output: [u8; 32],
}

/// The guest's panics are errors: an unknown command, and [`BLAKE3_TOO_LONG`]
/// (the expander's input check holds inside the zkVM). The other checks
/// rely on this: a guest whose failed check went unreported would pass them.
///
/// # Panics
///
/// If either run succeeds.
pub fn check_panics<Z: Zkvm>(zkvm: &Z) {
    for (command, what) in [
        (u8::MAX, "an unknown command"),
        (BLAKE3_TOO_LONG, "BLAKE3_TOO_LONG"),
    ] {
        assert!(
            zkvm.run(command, 0, 0).is_err(),
            "{} must fail on {what}: a guest's panic must be an error",
            Z::NAME
        );
    }
}

/// Every pair gives its reference vector inside `zkvm`, as it does on the
/// host (`tests/common/pairs.rs`).
///
/// # Panics
///
/// If a vector differs.
pub fn check_reference_vectors<Z: Zkvm>(zkvm: &Z) {
    if let Err(error) = zkvm.run(CHECK, 0, 0) {
        panic!("a reference vector differs inside {}: {error:?}", Z::NAME);
    }
}

/// Entry counts [`check_against_native`] tries on every pair.
const ENTRIES: [u64; 4] = [0, 1, 7, 300];

/// Inside `zkvm`, everything gives exactly what it gives natively:
/// - the expanders on every input length that matters ([`EXPANDERS`]);
/// - every pair, with [`ENTRIES`] entries: prove, assume, merge, equality and
///   zero, and the encoding ([`DIGEST`]).
///
/// # Panics
///
/// If a run fails (a check inside the guest) or a digest differs.
pub fn check_against_native<Z: Zkvm>(zkvm: &Z) {
    let inside = |command, pair, n| match zkvm.run(command, pair, n) {
        Ok(run) => run.output,
        Err(error) => panic!("command {command} on pair {pair} with {n} entries failed: {error:?}"),
    };
    assert_eq!(
        inside(EXPANDERS, 0, 0),
        expanders_digest(),
        "the expanders differ inside {}",
        Z::NAME
    );
    for pair in pairs() {
        for n in ENTRIES {
            let native = zkvm_bus_program::run(DIGEST, pair.index, n).expect("a digest");
            assert_eq!(
                inside(DIGEST, pair.index, n),
                native,
                "{} with {n} entries differs inside {}",
                pair.name,
                Z::NAME
            );
        }
    }
}

/// Iterations of each measurement.
const N: u64 = 100;

/// Prints the cost of every pair inside `zkvm`: `prove` per entry and `merge`
/// per bus, in steps and, if the zkVM has one, its cost model. Each figure is
/// `(run(N) − run(0)) / N`, so the guest's fixed work (reading the input,
/// building the buses) cancels out.
///
/// # Panics
///
/// If a run fails.
pub fn cost_table<Z: Zkvm>(zkvm: &Z) {
    let per_iteration = |command, pair| {
        let run = |n| zkvm.run(command, pair, n).expect("guest execution failed");
        let (zero, many) = (run(0), run(N));
        let steps = (many.steps - zero.steps) / N;
        let cost = zero
            .cost
            .zip(many.cost)
            .map(|(zero, many)| (many - zero) / N);
        (
            cost.map_or_else(|| "-".into(), |cost| cost.to_string()),
            steps,
        )
    };

    println!("{}", Z::NAME);
    println!(
        "{:<26} {:>6} {:>12} {:>12} {:>12} {:>12}",
        "pair", "bytes", "prove cost", "prove steps", "merge cost", "merge steps"
    );
    for pair in pairs() {
        let (prove_cost, prove_steps) = per_iteration(PROVE, pair.index);
        let (merge_cost, merge_steps) = per_iteration(MERGE, pair.index);
        println!(
            "{:<26} {:>6} {:>12} {:>12} {:>12} {:>12}",
            pair.name, pair.bytes, prove_cost, prove_steps, merge_cost, merge_steps
        );
    }
}
