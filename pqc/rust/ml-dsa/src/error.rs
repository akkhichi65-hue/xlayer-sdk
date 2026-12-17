use thiserror::Error;

/// Errors returned by this crate. Every fallible operation fails closed with a
/// typed error instead of panicking.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Error {
    /// An input had the wrong number of bytes.
    #[error("invalid {what} length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// What was being parsed (e.g. `"seed"`, `"signature"`).
        what: &'static str,
        /// Required length in bytes.
        expected: usize,
        /// Length that was supplied in bytes.
        actual: usize,
    },
    /// Precompile input shorter than `pk || sig` (the message may be empty,
    /// but the public key and signature must be present).
    #[error("precompile input too short: expected at least {min} bytes, got {actual}")]
    InputTooShort {
        /// Minimum input length in bytes.
        min: usize,
        /// Length that was supplied in bytes.
        actual: usize,
    },
    /// A hex string contained non-hex characters or an odd number of digits.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// A signing key that does not belong to the given public key or is
    /// malformed: on import, its `rho` or `tr = H(pk)` field does not match or
    /// an `s1` / `s2` coefficient is out of range; on signing, a signature made
    /// with it does not verify under the public key.
    #[error("invalid signing key: it does not match the public key")]
    InconsistentSigningKey,
    /// ML-DSA signing failed (rejection sampling did not finish within the
    /// implementation's iteration bound). Practically never happens.
    #[error("ML-DSA signing failed")]
    Signing,
    /// A precompile output word that is neither `0x..00` nor `0x..01`.
    #[error("invalid precompile output word")]
    InvalidOutput,
    /// The operating system random number generator failed.
    #[error("operating system random number generator failure")]
    Rng,
}
