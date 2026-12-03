//! zkvm-bus inside ZisK, where its expanders use the `keccak_f` and `blake3f`
//! precompiles, gives exactly what it gives natively. Execution only:
//! whether ZisK can prove these runs is not tested.

use zkvm_bus_harness::{check_against_native, check_panics, check_reference_vectors};
use zkvm_bus_zisk::{GUEST_BUILT, Zisk};

/// Whether the guest was built; a test without it is skipped.
fn guest_built() -> bool {
    if !GUEST_BUILT {
        eprintln!("skipped: the guest was not built (no ZisK toolchain, or SKIP_GUEST_BUILD)");
    }
    GUEST_BUILT
}

#[test]
fn panics_inside_zisk_are_errors() {
    if guest_built() {
        check_panics(&Zisk);
    }
}

#[test]
fn every_pair_matches_its_reference_vector_inside_zisk() {
    if guest_built() {
        check_reference_vectors(&Zisk);
    }
}

#[test]
fn zisk_gives_what_the_host_gives() {
    if guest_built() {
        check_against_native(&Zisk);
    }
}
