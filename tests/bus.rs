//! The format of every preset with every expander, rebuilt from independent
//! implementations and pinned by reference vectors; the expanders against
//! independent implementations; and the multiplicity limit. The bus laws are
//! in `properties.rs`.

include!("common/pairs.rs");

use sha3::{Digest, Keccak256};
use zkvm_bus::{
    Blake3, Bus, Expander, Goldilocks, Keccak, Lane, LtHash16, LtHash32, LtHash64,
    LtHashGoldilocks, Z2_16, Z2_32, Z2_64,
};

fn keccak256(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// What is expanded for `entry` in a bus of `n` lanes of type `id`, written
/// out by hand from the documented format.
fn expansion_input(id: &str, n: u32, entry: &[u8; 32]) -> Vec<u8> {
    let mut input = b"zkvm-bus/xof/v1".to_vec();
    input.push(u8::try_from(id.len()).unwrap());
    input.extend_from_slice(id.as_bytes());
    input.extend_from_slice(&n.to_le_bytes());
    input.extend_from_slice(entry);
    input
}

/// The format of `Bus<L, N, _>`, rebuilt from independent implementations:
/// a bus that proves one entry encodes exactly the start of the `blake3`
/// crate's XOF of `domain ‖ entry`; with Keccak, its first 32 bytes are
/// `keccak256(domain ‖ entry)` from the `sha3` crate.
fn check_format<L: Lane, const N: usize>() {
    for e in [[0_u8; 32], [0xff; 32], entry(12345)] {
        let input = expansion_input(L::ID, u32::try_from(N).unwrap(), &e);

        let mut bus = Bus::<L, N, Blake3>::new();
        bus.prove(&e);
        let mut expected = vec![0_u8; Bus::<L, N, Blake3>::BYTES];
        blake3::Hasher::new()
            .update(&input)
            .finalize_xof()
            .fill(&mut expected);
        assert_eq!(bus.to_bytes(), expected, "{}", L::ID);

        let mut bus = Bus::<L, N, Keccak>::new();
        bus.prove(&e);
        assert_eq!(bus.to_bytes()[..32], keccak256(&input), "{}", L::ID);
    }
}

#[test]
fn format_is_the_expansion_of_domain_and_entry() {
    check_format::<Goldilocks, 368>();
    check_format::<Z2_16, 1024>();
    check_format::<Z2_32, 1024>();
    check_format::<Z2_64, 1024>();
}

/// The presets are the documented parameters.
#[test]
fn presets() {
    assert_eq!(LtHashGoldilocks::<Blake3>::BYTES, 2944);
    assert_eq!(LtHash16::<Blake3>::BYTES, 2048);
    assert_eq!(LtHash32::<Blake3>::BYTES, 4096);
    assert_eq!(LtHash64::<Blake3>::BYTES, 8192);
}

/// Pins the format of every preset with every expander (the same vectors
/// are checked inside each zkVM by `zkvm/harness`; ZisK's is `zkvm/zisk`).
#[test]
fn reference_vectors() {
    macro_rules! check {
        ($name:ident, $lane:ty, $n:expr, $expander:ty, $vector:literal) => {
            assert_eq!(
                reference::<$lane, $n, $expander>(),
                $vector,
                stringify!($name)
            );
        };
    }
    for_each_pair!(check);
}

/// `n` words of `E`'s expansion of `input`.
fn expand<E: Expander>(input: &[u8], n: usize) -> Vec<u64> {
    let mut out = Vec::new();
    E::expand(input, n, |block| out.extend_from_slice(block));
    out
}

/// The Blake3 expander against the `blake3` crate's XOF, for every input
/// length it accepts (one block) and any number of words.
#[test]
#[cfg_attr(miri, ignore = "too slow under Miri")]
fn blake3_expander_matches_blake3_xof() {
    for len in 0..=64 {
        let input: Vec<u8> = (0..len).map(|i: u8| i.wrapping_mul(13) ^ 5).collect();
        let mut expected = [0_u8; 256 * 8];
        blake3::Hasher::new()
            .update(&input)
            .finalize_xof()
            .fill(&mut expected);
        for n in [0, 1, 7, 8, 9, 256] {
            let bytes: Vec<u8> = expand::<Blake3>(&input, n)
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect();
            assert_eq!(bytes, expected[..8 * n], "len {len}, {n} words");
        }
    }
}

#[test]
#[should_panic(expected = "at most one block")]
fn blake3_expander_rejects_longer_inputs() {
    expand::<Blake3>(&[0; 65], 1);
}

/// The Keccak expander on inputs of any length (one block, exactly one
/// block, several blocks) and any number of words: the blocks add up to the
/// words asked for, a longer output extends a shorter one, and the first 32
/// bytes are `keccak256` from an independent library.
#[test]
#[cfg_attr(miri, ignore = "too slow under Miri")]
fn keccak_expander_extends_keccak256_for_any_input() {
    for len in [0, 1, 62, 135, 136, 137, 272, 300] {
        let input: Vec<u8> = (0..len)
            .map(|i: u32| (i * 7 + 3).to_le_bytes()[0])
            .collect();
        let long = expand::<Keccak>(&input, 256);
        for n in [0, 1, 4, 17, 18, 256] {
            assert_eq!(
                expand::<Keccak>(&input, n),
                long[..n],
                "len {len}, {n} words"
            );
        }
        let first: Vec<u8> = long[..4].iter().flat_map(|w| w.to_le_bytes()).collect();
        assert_eq!(first, keccak256(&input), "len {len}");
    }
}

/// Multiplicities are modulo the order of the lanes. For LtHash16 the bound
/// is tight: an entry proven once and assumed 2^16 + 1 times balances (hence
/// `Lane::MAX_MULTIPLICITY`).
#[test]
#[cfg_attr(miri, ignore = "too slow under Miri: 2^16 merges")]
fn lthash16_multiplicities_wrap_at_2_16() {
    assert_eq!(Z2_16::MAX_MULTIPLICITY, (1 << 16) - 1);
    let e = entry(42);
    let mut bus = LtHash16::<Keccak>::new();
    bus.prove(&e);
    let mut extra = LtHash16::<Keccak>::new();
    extra.assume(&e);
    for _ in 0..=Z2_16::MAX_MULTIPLICITY + 1 {
        bus.merge(extra.to_bytes()).unwrap();
    }
    assert!(bus.is_zero(), "the documented limitation of LtHash16");
}
