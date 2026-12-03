//! Expanders: from an input to as many pseudorandom words as needed. One
//! file per expander.

mod blake3;
mod keccak;

pub use blake3::Blake3;
pub use keccak::Keccak;

/// Expands an input into a stream of pseudorandom `u64` words, as long as
/// needed: the step that turns a bus entry into one word per lane word
/// (RFC 9380 calls it `expand_message`). Implementations are
/// extendable-output functions (XOFs).
///
/// An expander is a function, not an implementation: where several
/// implementations exist (e.g. software and a zkVM precompile), the expander
/// picks one by target and they all produce exactly the same words.
pub trait Expander {
    /// Identifies the function (e.g. to label reference vectors). Not part
    /// of the expanded input: different functions already give different
    /// outputs.
    const ID: &'static str;

    /// Expand `input` to `words` words (the output byte stream read as
    /// little-endian `u64`s) and hand them to `sink` in order, in blocks
    /// whose lengths add up to exactly `words`.
    fn expand(input: &[u8], words: usize, sink: impl FnMut(&[u64]));
}
