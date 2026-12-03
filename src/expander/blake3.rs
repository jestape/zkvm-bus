//! BLAKE3 in extendable-output mode, for inputs of one block (at most 64
//! bytes: all a bus expands).
//!
//! A one-block input is a single chunk and the root of the tree, so its
//! output is just the compression of that block with an increasing counter.
//! Only the 7 rounds of the compression depend on the target: ZisK's
//! `blake3f` precompile inside the zkVM, the same rounds in software
//! anywhere else. Words are kept in the precompile's form: pairs of 32-bit
//! words in little-endian `u64`s.

use super::Expander;

/// BLAKE3's IV, as pairs of 32-bit words.
const IV: [u64; 4] = [
    0xBB67_AE85_6A09_E667,
    0xA54F_F53A_3C6E_F372,
    0x9B05_688C_510E_527F,
    0x5BE0_CD19_1F83_D9AB,
];
const CHUNK_START: u64 = 1 << 0;
const CHUNK_END: u64 = 1 << 1;
const ROOT: u64 = 1 << 3;
const BLOCK_LEN: usize = 64;

/// BLAKE3 in extendable-output mode (`Hasher::finalize_xof`), 64 bytes per
/// compression. Its first 32 bytes are `blake3(input)`.
///
/// Only for inputs of at most 64 bytes: it panics on longer ones.
#[derive(Debug)]
pub struct Blake3;

impl Expander for Blake3 {
    const ID: &'static str = "blake3-xof";

    fn expand(input: &[u8], words: usize, mut sink: impl FnMut(&[u64])) {
        assert!(
            input.len() <= BLOCK_LEN,
            "Blake3 expands at most one block (64 bytes)"
        );
        let mut block = [0_u8; BLOCK_LEN];
        block[..input.len()].copy_from_slice(input);
        let (lanes, _) = block.as_chunks::<8>();
        let message: [u64; 8] = core::array::from_fn(|i| u64::from_le_bytes(lanes[i]));
        let len_and_flags = input.len() as u64 | ((CHUNK_START | CHUNK_END | ROOT) << 32);

        let mut left = words;
        let mut counter = 0;
        while left > 0 {
            // The root's compression with output counter `counter`: chaining
            // value IV, then IV[0..4], the counter, the length and the flags.
            let mut state = [
                IV[0],
                IV[1],
                IV[2],
                IV[3],
                IV[0],
                IV[1],
                counter,
                len_and_flags,
            ];
            rounds(&mut state, &message);
            let out: [u64; 8] = core::array::from_fn(|i| {
                if i < 4 {
                    state[i] ^ state[i + 4]
                } else {
                    state[i] ^ IV[i - 4]
                }
            });
            let n = left.min(8);
            sink(&out[..n]);
            left -= n;
            counter += 1;
        }
    }
}

/// The 7 rounds, with ZisK's `blake3f` precompile.
#[cfg(all(target_os = "zkvm", target_vendor = "zisk"))]
fn rounds(state: &mut [u64; 8], message: &[u64; 8]) {
    ziskos::syscalls::syscall_blake3f(state, message);
}

/// The 7 rounds in software: the same function as the precompile.
#[cfg(not(all(target_os = "zkvm", target_vendor = "zisk")))]
fn rounds(state: &mut [u64; 8], message: &[u64; 8]) {
    /// Message schedule of each round.
    const SIGMA: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];
    #[expect(
        clippy::many_single_char_names,
        reason = "the names of the BLAKE3 specification"
    )]
    fn g(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(12);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(8);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(7);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "splits each u64 into its two 32-bit halves"
    )]
    fn unpack(w: &[u64; 8]) -> [u32; 16] {
        core::array::from_fn(|i| (w[i / 2] >> (32 * (i % 2))) as u32)
    }

    let (mut v, m) = (unpack(state), unpack(message));
    for s in &SIGMA {
        g(&mut v, [0, 4, 8, 12], m[s[0]], m[s[1]]);
        g(&mut v, [1, 5, 9, 13], m[s[2]], m[s[3]]);
        g(&mut v, [2, 6, 10, 14], m[s[4]], m[s[5]]);
        g(&mut v, [3, 7, 11, 15], m[s[6]], m[s[7]]);
        g(&mut v, [0, 5, 10, 15], m[s[8]], m[s[9]]);
        g(&mut v, [1, 6, 11, 12], m[s[10]], m[s[11]]);
        g(&mut v, [2, 7, 8, 13], m[s[12]], m[s[13]]);
        g(&mut v, [3, 4, 9, 14], m[s[14]], m[s[15]]);
    }
    *state = core::array::from_fn(|i| u64::from(v[2 * i]) | (u64::from(v[2 * i + 1]) << 32));
}
