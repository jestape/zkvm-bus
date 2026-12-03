//! ZisK's guest: reads `(command, pair, n)`, runs it with
//! `zkvm_bus_program::run` and commits its digest, if any. Inside ZisK,
//! zkvm-bus's expanders use the `keccak_f` and `blake3f` precompiles.

#![no_main]
ziskos::entrypoint!(main);

fn main() {
    let (command, pair, n) = ziskos::io::read::<(u8, u8, u64)>();
    if let Some(digest) = zkvm_bus_program::run(command, pair, n) {
        ziskos::io::commit_slice(&digest);
    }
}
