// Shared by `tests/bus.rs`, `tests/properties.rs` and the program every zkVM
// runs, `zkvm/program` (with `include!`): every preset with every expander,
// and its reference vector.
// The including file must have `Bus`, `Expander`, `Keccak`, `Lane`, the lane
// types and the expanders in scope.

/// Calls `$m!(name, lane, N, expander, vector)` for every preset with every
/// expander. The vector is [`reference`] of that bus: any change to the
/// lanes, the expansion or the encoding changes it, and must come with a new
/// version in the expansion's tag or the lane's ID.
macro_rules! for_each_pair {
    ($m:ident) => {
        $m!(lthash_goldilocks_keccak, Goldilocks, 368, Keccak, "6cbed558e659d510c1d6c380ba787deb57b8b8372414cb822bd76b6196fa3c61");
        $m!(lthash_goldilocks_blake3, Goldilocks, 368, Blake3, "34dd8f7d4eb773cec3336e65c209f2749592495935521c92166f6952dde00dfe");
        $m!(lthash16_keccak, Z2_16, 1024, Keccak, "bd2eb5be7898ef4734784e386a2b21f9cb048b12f6bf0f0ea4245e2475e67f37");
        $m!(lthash16_blake3, Z2_16, 1024, Blake3, "cf33deec4ee9911563301297ea85f0749d970b3f38852b6cdb905a62c7af9721");
        $m!(lthash32_keccak, Z2_32, 1024, Keccak, "59e9f65a9543ba85c2d5b0e3c97252e99a88ab6107ef61aa332f9426438a11df");
        $m!(lthash32_blake3, Z2_32, 1024, Blake3, "f9dbc52e099a57eb0c79bfb865bae9682bc5df6c30238176a5448b579d26af3f");
        $m!(lthash64_keccak, Z2_64, 1024, Keccak, "f734f8ca94e3df007a7712852160db12a7edaf75de943ea8390b6bbb6d8a3311");
        $m!(lthash64_blake3, Z2_64, 1024, Blake3, "b33fecdb325e4eb024b69d743885d057bf209f180f9ab3fd50e3310e4ab0a070");
    };
}

/// A distinct entry for each `i`.
#[allow(dead_code, reason = "not every includer uses it")]
fn entry(i: u64) -> [u8; 32] {
    let mut e = [0_u8; 32];
    e[..8].copy_from_slice(&i.to_le_bytes());
    e[8..16].copy_from_slice(&i.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    e
}

/// `keccak256`, as hex, of the bus that proves `[0; 32]` and `[1; 32]` and
/// assumes `[2; 32]` (the [`Keccak`] expander's first 32 bytes are
/// `keccak256`, checked against the `sha3` crate in `tests/bus.rs`).
#[allow(dead_code, reason = "not every includer uses it")]
fn reference<L: Lane, const N: usize, E: Expander>() -> String {
    use std::fmt::Write as _;
    let mut bus = Bus::<L, N, E>::new();
    bus.prove(&[0; 32]);
    bus.prove(&[1; 32]);
    bus.assume(&[2; 32]);
    let mut hex = String::new();
    Keccak::expand(bus.to_bytes(), 4, |words| {
        for byte in words.iter().flat_map(|w| w.to_le_bytes()) {
            write!(hex, "{byte:02x}").unwrap();
        }
    });
    hex
}
