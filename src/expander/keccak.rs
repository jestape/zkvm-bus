//! Keccak: the Keccak-256 sponge with its output extended.

use super::Expander;

/// The Keccak-256 sponge with its output extended (see [`Expander`]):
/// Keccak-f\[1600\], rate 136 bytes, Keccak padding, 17 words per
/// permutation. Its first 32 bytes are `keccak256(input)`.
///
/// Inside ZisK's zkVM the permutation is the `keccak_f` precompile; anywhere
/// else, the `keccak` crate.
#[derive(Debug)]
pub struct Keccak;

impl Expander for Keccak {
    const ID: &'static str = "keccak256-xof";

    fn expand(input: &[u8], words: usize, sink: impl FnMut(&[u64])) {
        let mut sponge = Sponge::new();
        sponge.absorb(input);
        sponge.pad();
        sponge.squeeze(words, sink);
    }
}

/// Bytes of the state that input is XORed into and output is read from: the
/// rate of Keccak-256 (the other 64 bytes are the capacity).
const RATE: usize = 136;

/// A Keccak sponge with the parameters of Keccak-256 (FIPS 202's sponge with
/// the original Keccak padding), in its three phases: [`Sponge::absorb`],
/// [`Sponge::pad`] and [`Sponge::squeeze`].
struct Sponge {
    /// The 1600-bit state as 25 little-endian lanes.
    state: [u64; 25],
    /// Next byte of the rate that [`Sponge::absorb`] XORs into.
    offset: usize,
}

impl Sponge {
    fn new() -> Self {
        Self {
            state: [0; 25],
            offset: 0,
        }
    }

    /// XOR `input` into the rate, permuting whenever it is full: a whole lane
    /// (8 bytes) at a time where it is aligned, byte by byte otherwise (e.g.
    /// the tail). The rate is a multiple of 8, so a lane never crosses it.
    fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.offset.is_multiple_of(8)
                && let Some((lane, rest)) = input.split_first_chunk::<8>()
            {
                self.state[self.offset / 8] ^= u64::from_le_bytes(*lane);
                self.offset += 8;
                input = rest;
            } else {
                self.xor_byte(self.offset, input[0]);
                self.offset += 1;
                input = &input[1..];
            }
            if self.offset == RATE {
                keccak_f(&mut self.state);
                self.offset = 0;
            }
        }
    }

    /// Keccak padding (pad10*1): a `1` bit right after the input and a `1`
    /// bit at the end of the rate (the same byte if only one is left).
    fn pad(&mut self) {
        self.xor_byte(self.offset, 0x01);
        self.xor_byte(RATE - 1, 0x80);
    }

    /// Hand `words` words of output to `sink`: permute, read the rate (17
    /// words), repeat. The first permutation also ends the absorbing.
    fn squeeze(&mut self, words: usize, mut sink: impl FnMut(&[u64])) {
        let mut left = words;
        while left > 0 {
            keccak_f(&mut self.state);
            let n = left.min(RATE / 8);
            sink(&self.state[..n]);
            left -= n;
        }
    }

    /// XOR `byte` into byte `offset` of the state (lanes are little-endian).
    fn xor_byte(&mut self, offset: usize, byte: u8) {
        self.state[offset / 8] ^= u64::from(byte) << (8 * (offset % 8));
    }
}

/// Keccak-f\[1600\] with ZisK's precompile.
#[cfg(all(target_os = "zkvm", target_vendor = "zisk"))]
fn keccak_f(state: &mut [u64; 25]) {
    // SAFETY: the syscall permutes the 25 lanes in place and touches nothing else.
    unsafe { ziskos::syscalls::syscall_keccak_f(state) };
}

/// Keccak-f\[1600\] in software.
#[cfg(not(all(target_os = "zkvm", target_vendor = "zisk")))]
fn keccak_f(state: &mut [u64; 25]) {
    keccak::f1600(state);
}
