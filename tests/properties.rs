//! Property-based tests (proptest): the bus laws with random entries, random
//! consumer groupings and random orders, for every preset with every
//! expander. Failing cases are shrunk to a minimal one.

#![cfg(not(miri))] // thousands of expansions: too slow under Miri

include!("common/pairs.rs");

use proptest::prelude::*;
use zkvm_bus::{
    Blake3, Bus, BusError, Expander, Goldilocks, Keccak, Lane, LtHashGoldilocks, Z2_16, Z2_32,
    Z2_64,
};

/// Up to 12 random entries.
fn entries() -> impl Strategy<Value = Vec<[u8; 32]>> {
    prop::collection::vec(any::<[u8; 32]>(), 1..12)
}

/// `assumed` spread over `groups` consumer buses following `placement`,
/// merged in the order `order` together with the producer of `proven`.
fn balance<L: Lane, const N: usize, E: Expander>(
    proven: &[[u8; 32]],
    assumed: &[[u8; 32]],
    placement: &[usize],
    order: &[usize],
) -> Bus<L, N, E> {
    let groups = order.len();
    let mut producer = Bus::<L, N, E>::new();
    for e in proven {
        producer.prove(e);
    }
    let mut consumers: Vec<Bus<L, N, E>> = (0..groups).map(|_| Bus::new()).collect();
    for (i, e) in assumed.iter().enumerate() {
        consumers[placement[i % placement.len()] % groups].assume(e);
    }
    let mut total = Bus::<L, N, E>::new();
    for (k, &g) in order.iter().enumerate() {
        if k == order.len() / 2 {
            total.merge(producer.to_bytes()).unwrap();
        }
        total.merge(consumers[g].to_bytes()).unwrap();
    }
    total
}

/// A random number of consumer groups (1..6): where each entry goes, and a
/// random order of the groups.
fn grouping() -> impl Strategy<Value = (Vec<usize>, Vec<usize>)> {
    (1_usize..6).prop_flat_map(|groups| {
        (
            prop::collection::vec(0..groups, 1..16),
            Just((0..groups).collect::<Vec<_>>()).prop_shuffle(),
        )
    })
}

macro_rules! bus_laws {
    ($module:ident, $lane:ty, $n:expr, $expander:ty, $vector:literal) => {
        mod $module {
            use super::*;
            type L = $lane;
            const N: usize = $n;
            type E = $expander;

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(48))]

                /// Assuming exactly what was proven balances, in any grouping
                /// and order.
                #[test]
                fn balances(entries in entries(), (placement, order) in grouping()) {
                    let mut assumed = entries.clone();
                    assumed.reverse();
                    prop_assert!(balance::<L, N, E>(&entries, &assumed, &placement, &order).is_zero());
                }

                /// Leaving one entry out, assuming one twice or changing one
                /// bit of one is detected.
                #[test]
                fn detects_wrong_consumption(
                    entries in entries(),
                    (placement, order) in grouping(),
                    which in any::<prop::sample::Index>(),
                    bit in 0_usize..256,
                ) {
                    let i = which.index(entries.len());
                    let mut missing = entries.clone();
                    missing.remove(i);
                    prop_assert!(!balance::<L, N, E>(&entries, &missing, &placement, &order).is_zero());

                    let mut twice = entries.clone();
                    twice.push(entries[i]);
                    prop_assert!(!balance::<L, N, E>(&entries, &twice, &placement, &order).is_zero());

                    let mut changed = entries.clone();
                    changed[i][bit / 8] ^= 1 << (bit % 8);
                    prop_assert!(!balance::<L, N, E>(&entries, &changed, &placement, &order).is_zero());
                }

                /// Merging is commutative and associative, and `prove` and
                /// `assume` of the same entry cancel out.
                #[test]
                fn merge_is_a_commutative_group_law(
                    a in entries(), b in entries(), c in entries(),
                ) {
                    let bus = |proven: &[[u8; 32]], assumed: &[[u8; 32]]| {
                        let mut bus = Bus::<L, N, E>::new();
                        for e in proven {
                            bus.prove(e);
                        }
                        for e in assumed {
                            bus.assume(e);
                        }
                        bus
                    };
                    let (x, y, z) = (bus(&a, &b), bus(&b, &c), bus(&c, &a));
                    let mut xy_z = x.clone();
                    xy_z.merge(y.to_bytes()).unwrap();
                    xy_z.merge(z.to_bytes()).unwrap();
                    let mut zy = z.clone();
                    zy.merge(y.to_bytes()).unwrap();
                    let mut x_zy = x.clone();
                    x_zy.merge(zy.to_bytes()).unwrap();
                    prop_assert_eq!(&xy_z, &x_zy);
                    // a − b + b − c + c − a = 0
                    prop_assert!(xy_z.is_zero());
                }

                /// Any byte string of the wrong length is rejected and leaves
                /// the bus unchanged.
                #[test]
                fn rejects_wrong_lengths(
                    entry in any::<[u8; 32]>(),
                    bytes in prop::collection::vec(any::<u8>(), 0..9000),
                ) {
                    prop_assume!(bytes.len() != Bus::<L, N, E>::BYTES);
                    let mut bus = Bus::<L, N, E>::new();
                    bus.prove(&entry);
                    let before = bus.clone();
                    prop_assert_eq!(
                        bus.merge(&bytes),
                        Err(BusError::Length { expected: Bus::<L, N, E>::BYTES, actual: bytes.len() })
                    );
                    prop_assert_eq!(bus, before);
                }
            }
        }
    };
}

for_each_pair!(bus_laws);

proptest! {
    /// LtHashGoldilocks accepts any lanes (lazily reduced representatives), and
    /// a bus is zero exactly when every lane is `0` or `p`. Lanes `0`, `p`
    /// and random values are mixed so that both outcomes occur.
    #[test]
    fn lthash_goldilocks_accepts_any_lane(
        lanes in prop::collection::vec(
            prop_oneof![60 => Just(0), 40 => Just(Goldilocks::P), 1 => any::<u64>()],
            368,
        ),
    ) {
        let bytes: Vec<u8> = lanes.iter().flat_map(|l| l.to_le_bytes()).collect();
        let mut bus = LtHashGoldilocks::<Keccak>::new();
        prop_assert_eq!(bus.merge(&bytes), Ok(()));
        prop_assert_eq!(bus.to_bytes(), &bytes[..]);
        let zero = lanes.iter().all(|l| *l == 0 || *l == Goldilocks::P);
        prop_assert_eq!(bus.is_zero(), zero);
        prop_assert_eq!(bus == Bus::new(), zero);
    }
}
