# zkvm-bus

A multiset bus between zkVM proofs.

> **Disclaimer:** this is a personal project, not meant to be used in production. It has not been audited, and its main preset (`LtHashGoldilocks`) has no published security analysis. Its API and output may change without notice.

Each proof puts entries on the bus (`prove`) or takes them off (`assume`). The buses of several proofs are combined (`merge`) in any order and any grouping. Once every bus taking part has been combined, the result is zero if and only if every entry that was proven was assumed exactly as many times. Collisions are the only exception, and they are computationally infeasible.

Typical use: split a computation across several proofs and check, when aggregating them, that what one proof consumes is exactly what another produced.

```rust
use zkvm_bus::{Blake3, LtHashGoldilocks};

type MyBus = LtHashGoldilocks<Blake3>;

// Entries: collision-resistant 32-byte digests of what is exchanged,
// covering its whole meaning (domain, kind, fields).
let (a, b) = ([0xaa; 32], [0xbb; 32]);

let mut producer = MyBus::new();
producer.prove(&a);
producer.prove(&b);

let mut consumer = MyBus::new();
consumer.assume(&b);
consumer.assume(&a);

// The aggregator merges the encodings of every proof's bus.
let mut total = MyBus::new();
total.merge(producer.to_bytes()).unwrap();
total.merge(consumer.to_bytes()).unwrap();
assert!(total.is_zero());
```

`no_std`, no allocation, and one dependency (`thiserror`, without `std`).

## How it works

A bus is `Bus<L, N, E>`: an LtHash-style sum `Σ ±h(entry)`.

- **The sum:** `N` lanes of type `L`, added lane by lane:
  - `Goldilocks`: lanes in `GF(p)`, with `p = 2^64 − 2^32 + 1`;
  - `Z2_16`, `Z2_32`, `Z2_64`: lanes in `Z_{2^k}`.

  The arithmetic works on whole `u64` words. `u16` and `u32` lanes are added several at a time, with SWAR.
- **The hash into it:** `h(entry)` is the first `N` lanes of `E::expand(domain ‖ entry)`, where `E` is:
  - `Blake3`: BLAKE3's extendable output;
  - `Keccak`: Keccak-256's sponge, squeezed.

  The domain is the versioned tag `zkvm-bus/xof/v1`, the lane type's ID and `N`, so no two kinds of bus share inputs.
- **The encoding:** the lanes as little-endian integers (`to_bytes`, `merge`). Any byte string of the right length is a valid bus.

### Inside a zkVM

Inside [ZisK](https://github.com/0xPolygonHermez/zisk), the expanders use its `keccak_f` and `blake3f` precompiles. Everywhere else, including other zkVMs, they run in software, with exactly the same output. Tests check that both paths agree.

## Presets

Use a preset unless you have analysed your own parameters:

| Preset | Lanes | Bytes | Security |
|---|---|---|---|
| `LtHashGoldilocks<E>` | 368 in `GF(p)` | 2944 | Prime modulus, so the two-bit lifting attack of [ePrint 2026/2083](https://eprint.iacr.org/2026/2083) does not apply. No published estimate. |
| `LtHash16<E>` | 1024 in `Z_{2^16}` | 2048 | **Broken**: 2^83 (ePrint 2026/2083). |
| `LtHash32<E>` | 1024 in `Z_{2^32}` | 4096 | 2^163.6 (ePrint 2026/2083). |
| `LtHash64<E>` | 1024 in `Z_{2^64}` | 8192 | Non-standard. No published analysis. |

`LtHashGoldilocks` is the one to use. It is the cheapest of those not known to be broken, and 368 Goldilocks lanes is the same group ZisK uses to aggregate its own instances. The others are here for comparison.

**Multiplicities:** a bus is only sound while no entry is proven or assumed, net, more times than its lane's `MAX_MULTIPLICITY`. That is `p − 1` for Goldilocks and `2^k − 1` for `Z_{2^k}`. Past that limit, an entry proven once and assumed `MAX_MULTIPLICITY + 2` times balances.

## Cost inside ZisK

Measured in ZisK's emulator, in ZisK's cost units (which weigh each precompile by its price) and in executed steps:
- `prove` is per entry;
- `merge` is per bus.

| Preset | Expander | `prove` cost | `prove` steps | `merge` cost | `merge` steps |
|---|---|---:|---:|---:|---:|
| `LtHashGoldilocks` | Keccak | 1,302,962 | 4,447 | 294,386 | 3,505 |
| `LtHashGoldilocks` | Blake3 | 830,155 | 6,304 | 295,279 | 3,515 |
| `LtHash16` | Keccak | 1,008,389 | 3,612 | 290,931 | 3,077 |
| `LtHash16` | Blake3 | 647,836 | 4,871 | 290,931 | 3,077 |
| `LtHash32` | Keccak | 1,953,773 | 6,954 | 581,490 | 6,149 |
| `LtHash32` | Blake3 | 1,287,565 | 9,639 | 581,490 | 6,149 |
| `LtHash64` | Keccak | 3,253,643 | 8,508 | 569,290 | 7,173 |
| `LtHash64` | Blake3 | 1,971,705 | 13,920 | 569,290 | 7,173 |

## Testing

```sh
cargo test
```

This runs:
- unit tests, including the `unsafe` views of the lanes; they also run under Miri (`cargo +nightly miri test`);
- reference vectors for every preset with every expander;
- the expanders against the `blake3` and `sha3` crates;
- property tests of the bus laws: balance, commutativity, and detection of wrong consumption.

### Inside zkVMs

`zkvm/` checks and measures the crate inside zkVMs, through a layer that doesn't depend on the zkVM:

```
zkvm/
  program/     what every zkVM's guest runs: the commands and checks
  harness/     the Zkvm trait, the tests and the cost table, for any zkVM
  zisk/        ZisK: its guest, and a host that implements Zkvm
```

The tests check, inside the zkVM, that:
- the guest's panics are reported as errors;
- every preset matches its reference vector;
- every operation, on 0, 1, 7 and 300 entries, and the expanders on every input length that matters, give exactly the digests the host computes natively.

They only execute the guest. Whether the zkVM can prove these runs is not tested.

To run them for ZisK, you need ZisK's toolchain (`cargo-zisk`):

```sh
cd zkvm/zisk/host
cargo test    # the checks above
cargo bench   # the cost table
```

> **Temporary:** the ZisK host reads costs through `zisk_sdk::run`'s profile, a change to ZisK that is not released yet. Until it is, `zkvm/zisk/host/Cargo.toml` patches `zisk-sdk` to a clone of ZisK with that change, expected next to this repository (`../zisk`).

To add another zkVM, add `zkvm/<name>/guest`, which reads `(command, pair, n)`, calls `zkvm_bus_program::run` and commits the digest it returns. Then add `zkvm/<name>/host`, which implements `zkvm_bus_harness::Zkvm` and calls the harness from its tests and benchmark. Each zkVM is its own package with its own `Cargo.lock`, so their SDKs never conflict.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
