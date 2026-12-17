//! ML-DSA-65 (FIPS 204) SDK for the XLayer ML-DSA verifier precompile.
//!
//! - [`keygen_from_seed`] / [`generate`] create a keypair from the 32-byte
//!   FIPS 204 seed `ξ`.
//! - [`sign`] produces a 3309-byte signature over a message of any length
//!   using pure FIPS 204 `ML-DSA.Sign` with an empty context string and the
//!   hedged variant (fresh randomness per signature);
//!   [`sign_deterministic`] is the deterministic variant (`rnd = 0^32`).
//! - [`verify`] is pure FIPS 204 `ML-DSA.Verify` with an empty context string.
//! - [`encode_verify_input`] builds the precompile calldata,
//!   [`estimate_gas`] returns its gas cost and [`decode_output`] reads the
//!   precompile's 32-byte result word.
//!
//! All operations use the portable `libcrux-ml-dsa` implementation, the same
//! code path as the chain-side precompile.
//!
//! ```
//! use xlayer_ml_dsa::{
//!     decode_output, encode_verify_input, estimate_gas, generate, sign, verify, MIN_INPUT_LEN,
//! };
//!
//! let (sk, pk) = generate()?;
//! let msg = [0x42u8; 32]; // usually a 32-byte digest
//! let sig = sign(&sk, &msg)?;
//! assert!(verify(&pk, &msg, &sig));
//!
//! let calldata = encode_verify_input(&pk, &sig, &msg);
//! assert_eq!(calldata.len(), MIN_INPUT_LEN + msg.len());
//! assert_eq!(estimate_gas(msg.len()), 9006);
//! // send `calldata` to ML_DSA_PRECOMPILE_ADDRESS via eth_call, then:
//! let mut word = [0u8; 32];
//! word[31] = 1;
//! assert!(decode_output(&word)?);
//! # Ok::<(), xlayer_ml_dsa::Error>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;
mod precompile;

use core::fmt;

use libcrux_ml_dsa::ml_dsa_65::{self, MLDSA65Signature, MLDSA65VerificationKey};
use zeroize::{Zeroize, Zeroizing};

pub use error::Error;
pub use precompile::{
    decode_output, decode_verify_input, encode_output, encode_verify_input, estimate_gas,
    verify_input, BASE_GAS, GAS_PER_WORD, MIN_INPUT_LEN, ML_DSA_PRECOMPILE_ADDRESS,
    ML_DSA_PRECOMPILE_ADDRESS_HEX, OUTPUT_LEN,
};

/// Length of the FIPS 204 key generation seed `ξ` (`ML-DSA.KeyGen_internal`).
pub const SEED_LEN: usize = libcrux_ml_dsa::KEY_GENERATION_RANDOMNESS_SIZE;
/// Length of an ML-DSA-65 public key `rho || t1`.
pub const PK_LEN: usize = 1952;
/// Length of an ML-DSA-65 signing key `rho || K || tr || s1 || s2 || t0`.
pub const SK_LEN: usize = 4032;
/// Length of an ML-DSA-65 signature.
pub const SIG_LEN: usize = 3309;

/// Length of the per-signature randomness `rnd`.
const RND_LEN: usize = libcrux_ml_dsa::SIGNING_RANDOMNESS_SIZE;
/// Length of `rho`, the public matrix seed at the start of both keys.
const RHO_LEN: usize = 32;
/// Offset and length of `tr = H(pk, 64)` inside the signing key.
const TR_OFFSET: usize = 64;
const TR_LEN: usize = 64;
/// Offset of `s1` inside the signing key, right after `tr`.
const S1_OFFSET: usize = TR_OFFSET + TR_LEN;
/// Length of `s1 || s2`: `l + k = 5 + 6` polynomials of 256 coefficients,
/// packed at 4 bits per coefficient.
const S1_S2_LEN: usize = (5 + 6) * 256 / 2;
/// `eta` of ML-DSA-65: every `s1` / `s2` coefficient lies in `[-eta, eta]`.
const ETA: u8 = 4;
/// Fixed message signed and verified when a signing key is imported.
const SELF_TEST_MSG: &[u8] = b"xlayer-ml-dsa signing key import self-test";

/// The context string. The XLayer precompile only supports pure ML-DSA with
/// an empty context, so it is never exposed.
const CONTEXT: &[u8] = b"";

/// An ML-DSA-65 signing key, together with its public key.
///
/// Secret material is zeroized on drop and never printed by `Debug`.
pub struct SigningKey {
    sk: Box<[u8; SK_LEN]>,
    vk: VerifyingKey,
}

/// An ML-DSA-65 public (verifying) key.
#[derive(Clone)]
pub struct VerifyingKey(MLDSA65VerificationKey);

/// An ML-DSA-65 signature (always exactly [`SIG_LEN`] bytes).
#[derive(Clone)]
pub struct Signature(MLDSA65Signature);

/// Derives a keypair from the 32-byte FIPS 204 seed `ξ`
/// (`ML-DSA.KeyGen_internal`).
///
/// Deterministic: the same seed always yields the same keypair. The seed is
/// secret; keep it as protected as the signing key itself.
pub fn keygen_from_seed(seed: &[u8; SEED_LEN]) -> (SigningKey, VerifyingKey) {
    let mut sk = Box::new([0u8; SK_LEN]);
    let mut vk = [0u8; PK_LEN];
    ml_dsa_65::portable::generate_key_pair_mut(*seed, &mut sk, &mut vk);
    let vk = VerifyingKey(MLDSA65VerificationKey::new(vk));
    (SigningKey { sk, vk: vk.clone() }, vk)
}

/// Same as [`keygen_from_seed`] for a seed of unchecked length.
///
/// # Errors
/// [`Error::InvalidLength`] if `seed` is not exactly [`SEED_LEN`] bytes.
pub fn keygen_from_seed_slice(seed: &[u8]) -> Result<(SigningKey, VerifyingKey), Error> {
    let seed: &[u8; SEED_LEN] = seed
        .try_into()
        .map_err(|_| invalid_length("seed", SEED_LEN, seed.len()))?;
    Ok(keygen_from_seed(seed))
}

/// Generates a fresh keypair from a seed drawn from the operating system
/// CSPRNG.
///
/// # Errors
/// [`Error::Rng`] if the operating system random number generator fails.
pub fn generate() -> Result<(SigningKey, VerifyingKey), Error> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Rng)?;
    Ok(keygen_from_seed(&seed))
}

/// Signs a message of any length with pure FIPS 204 `ML-DSA.Sign`, an empty
/// context string and the hedged variant (`rnd` drawn from the operating
/// system CSPRNG). Signatures differ between calls but all verify. Every
/// signature is verified under the key's public key before it is returned.
///
/// # Errors
/// [`Error::Rng`] if the operating system random number generator fails,
/// [`Error::Signing`] if signing fails (practically never),
/// [`Error::InconsistentSigningKey`] if the signature does not verify under
/// the key's public key (a corrupted signing key or a fault during signing).
pub fn sign(sk: &SigningKey, msg: &[u8]) -> Result<Signature, Error> {
    let mut rnd = Zeroizing::new([0u8; RND_LEN]);
    getrandom::fill(rnd.as_mut()).map_err(|_| Error::Rng)?;
    sign_internal(sk, msg, *rnd)
}

/// Signs a message of any length with pure FIPS 204 `ML-DSA.Sign`, an empty
/// context string and the deterministic variant (`rnd = 0^32`). The same key
/// and message always give the same signature; prefer [`sign`] in production.
/// The signature is verified under the key's public key before it is returned.
///
/// # Errors
/// [`Error::Signing`] if signing fails (practically never),
/// [`Error::InconsistentSigningKey`] if the signature does not verify under
/// the key's public key.
pub fn sign_deterministic(sk: &SigningKey, msg: &[u8]) -> Result<Signature, Error> {
    sign_internal(sk, msg, [0u8; RND_LEN])
}

/// Verifies a signature with pure FIPS 204 `ML-DSA.Verify` and an empty
/// context string, matching the XLayer precompile. Malformed signatures
/// (e.g. a bad hint encoding) are reported as invalid.
pub fn verify(pk: &VerifyingKey, msg: &[u8], sig: &Signature) -> bool {
    ml_dsa_65::portable::verify(&pk.0, msg, CONTEXT, &sig.0).is_ok()
}

/// Same as [`verify`] for a raw public key and signature of unchecked length.
///
/// # Errors
/// [`Error::InvalidLength`] if the public key or signature has the wrong
/// length. A well-formed but invalid signature returns `Ok(false)`.
pub fn verify_bytes(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
    let pk = VerifyingKey::from_bytes(pk)?;
    let sig = Signature::from_bytes(sig)?;
    Ok(verify(&pk, msg, &sig))
}

fn sign_internal(sk: &SigningKey, msg: &[u8], rnd: [u8; RND_LEN]) -> Result<Signature, Error> {
    let mut sig = [0u8; SIG_LEN];
    ml_dsa_65::portable::sign_mut(&sk.sk, msg, CONTEXT, rnd, &mut sig)
        .map_err(|_| Error::Signing)?;
    let sig = Signature(MLDSA65Signature::new(sig));
    // Import checks cannot see every corruption (e.g. of `t0`), and such a
    // key makes some signatures invalid. Never return one: verify first.
    if !verify(&sk.vk, msg, &sig) {
        return Err(Error::InconsistentSigningKey);
    }
    Ok(sig)
}

/// Returns `true` if every 4-bit `s1` / `s2` coefficient encodes a value in
/// `[-eta, eta]`, i.e. is at most `2 * eta` (FIPS 204 `BitPack(s, eta, eta)`).
/// Scans all bytes without an early exit.
fn eta_coefficients_in_range(packed: &[u8]) -> bool {
    let mut bad = 0u8;
    for &b in packed {
        bad |= u8::from((b & 0x0f) > 2 * ETA) | u8::from((b >> 4) > 2 * ETA);
    }
    bad == 0
}

fn invalid_length(what: &'static str, expected: usize, actual: usize) -> Error {
    Error::InvalidLength {
        what,
        expected,
        actual,
    }
}

fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn decode_hex_into(s: &str, out: &mut [u8], what: &'static str) -> Result<(), Error> {
    let s = strip_hex_prefix(s);
    if s.len() % 2 != 0 {
        return Err(Error::InvalidHex);
    }
    if s.len() / 2 != out.len() {
        return Err(invalid_length(what, out.len(), s.len() / 2));
    }
    hex::decode_to_slice(s, out).map_err(|_| Error::InvalidHex)
}

/// Appends `0x`-prefixed lowercase hex without intermediate allocations, so
/// secret bytes only ever live in the caller-provided buffer.
fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push_str("0x");
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    push_hex(&mut s, bytes);
    s
}

impl SigningKey {
    /// See [`keygen_from_seed`].
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        keygen_from_seed(seed).0
    }

    /// See [`generate`].
    ///
    /// # Errors
    /// [`Error::Rng`] if the operating system random number generator fails.
    pub fn generate() -> Result<Self, Error> {
        generate().map(|(sk, _)| sk)
    }

    /// Parses a [`SK_LEN`]-byte FIPS 204 signing key belonging to `pk`.
    ///
    /// An ML-DSA signing key does not contain its public key, so the public
    /// key must be supplied. The key is accepted only if:
    ///
    /// 1. its `rho` and `tr` fields match `pk` (`tr = SHAKE256(pk, 64)`);
    /// 2. every `s1` / `s2` coefficient is in `[-eta, eta]`;
    /// 3. a deterministic signature over a fixed message, made with the key,
    ///    verifies under `pk`.
    ///
    /// Check 3 catches a corrupted `s1`, which the first two cannot see and
    /// which would otherwise make every signature fail verification. It costs
    /// about one signature plus one verification. Changes that still yield
    /// valid signatures (for example to `K`, or an in-range change to `s2` or
    /// `t0`) may be accepted. Prefer storing the 32-byte seed and calling
    /// [`keygen_from_seed`] instead.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length,
    /// [`Error::InconsistentSigningKey`] if the key does not belong to `pk`
    /// or is malformed.
    pub fn from_bytes(bytes: &[u8], pk: &VerifyingKey) -> Result<Self, Error> {
        if bytes.len() != SK_LEN {
            return Err(invalid_length("signing key", SK_LEN, bytes.len()));
        }
        let pk_bytes = pk.as_bytes();
        let tr: [u8; TR_LEN] = libcrux_sha3::shake256(pk_bytes);
        if bytes[..RHO_LEN] != pk_bytes[..RHO_LEN] || bytes[TR_OFFSET..TR_OFFSET + TR_LEN] != tr {
            return Err(Error::InconsistentSigningKey);
        }
        if !eta_coefficients_in_range(&bytes[S1_OFFSET..S1_OFFSET + S1_S2_LEN]) {
            return Err(Error::InconsistentSigningKey);
        }
        let mut sk = Box::new([0u8; SK_LEN]);
        sk.copy_from_slice(bytes);
        // `key` is zeroized on drop if the self-test below rejects it.
        let key = Self { sk, vk: pk.clone() };
        match sign_deterministic(&key, SELF_TEST_MSG) {
            Ok(sig) if verify(pk, SELF_TEST_MSG, &sig) => Ok(key),
            _ => Err(Error::InconsistentSigningKey),
        }
    }

    /// Parses a hex (optionally `0x`-prefixed) signing key belonging to `pk`.
    /// See [`Self::from_bytes`].
    ///
    /// # Errors
    /// [`Error::InvalidHex`], [`Error::InvalidLength`] or
    /// [`Error::InconsistentSigningKey`].
    pub fn from_hex(s: &str, pk: &VerifyingKey) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; SK_LEN]);
        decode_hex_into(s, bytes.as_mut(), "signing key")?;
        Self::from_bytes(bytes.as_ref(), pk)
    }

    /// Serializes the signing key; the returned buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SK_LEN]> {
        Zeroizing::new(*self.sk)
    }

    /// Serializes the signing key as `0x`-prefixed lowercase hex; the returned
    /// string is zeroized on drop.
    pub fn to_hex(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::with_capacity(2 + 2 * SK_LEN));
        push_hex(&mut s, self.sk.as_slice());
        s
    }

    /// Returns the matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.vk.clone()
    }

    /// See [`sign`].
    ///
    /// # Errors
    /// [`Error::Rng`], [`Error::Signing`] or [`Error::InconsistentSigningKey`].
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        sign(self, msg)
    }

    /// See [`sign_deterministic`].
    ///
    /// # Errors
    /// [`Error::Signing`] or [`Error::InconsistentSigningKey`].
    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<Signature, Error> {
        sign_deterministic(self, msg)
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.vk)
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Parses a [`PK_LEN`]-byte public key `rho || t1`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; PK_LEN] = bytes
            .try_into()
            .map_err(|_| invalid_length("public key", PK_LEN, bytes.len()))?;
        Ok(Self(MLDSA65VerificationKey::new(bytes)))
    }

    /// Parses a hex (optionally `0x`-prefixed) public key.
    ///
    /// # Errors
    /// [`Error::InvalidHex`] or [`Error::InvalidLength`].
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let mut bytes = [0u8; PK_LEN];
        decode_hex_into(s, &mut bytes, "public key")?;
        Ok(Self(MLDSA65VerificationKey::new(bytes)))
    }

    /// Returns the raw public key bytes.
    pub fn as_bytes(&self) -> &[u8; PK_LEN] {
        self.0.as_ref()
    }

    /// Serializes the public key as `0x`-prefixed lowercase hex.
    pub fn to_hex(&self) -> String {
        to_hex(self.as_bytes())
    }

    /// See [`verify`].
    pub fn verify(&self, msg: &[u8], sig: &Signature) -> bool {
        verify(self, msg, sig)
    }
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for VerifyingKey {}

impl AsRef<[u8]> for VerifyingKey {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VerifyingKey({}.., {PK_LEN} bytes)",
            to_hex(&self.as_bytes()[..8])
        )
    }
}

impl fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Signature {
    /// Parses a [`SIG_LEN`]-byte signature `c~ || z || h`.
    ///
    /// Only the length is checked here; a malformed encoding makes
    /// [`verify`] return `false`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; SIG_LEN] = bytes
            .try_into()
            .map_err(|_| invalid_length("signature", SIG_LEN, bytes.len()))?;
        Ok(Self(MLDSA65Signature::new(bytes)))
    }

    /// Parses a hex (optionally `0x`-prefixed) signature.
    ///
    /// # Errors
    /// [`Error::InvalidHex`] or [`Error::InvalidLength`].
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let mut bytes = [0u8; SIG_LEN];
        decode_hex_into(s, &mut bytes, "signature")?;
        Ok(Self(MLDSA65Signature::new(bytes)))
    }

    /// Returns the raw signature bytes.
    pub fn as_bytes(&self) -> &[u8; SIG_LEN] {
        self.0.as_ref()
    }

    /// Serializes the signature as `0x`-prefixed lowercase hex.
    pub fn to_hex(&self) -> String {
        to_hex(self.as_bytes())
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Signature {}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Signature({}.., {SIG_LEN} bytes)",
            to_hex(&self.as_bytes()[..8])
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libcrux_sizes_match_constants() {
        assert_eq!(MLDSA65VerificationKey::len(), PK_LEN);
        assert_eq!(ml_dsa_65::MLDSA65SigningKey::len(), SK_LEN);
        assert_eq!(MLDSA65Signature::len(), SIG_LEN);
        assert_eq!(SEED_LEN, 32);
        assert_eq!(RND_LEN, 32);
        assert_eq!(S1_OFFSET + S1_S2_LEN + 6 * 416, SK_LEN);
    }

    #[test]
    fn eta_range_check() {
        assert!(eta_coefficients_in_range(&[0x00, 0x88, 0x18, 0x81]));
        assert!(!eta_coefficients_in_range(&[0x00, 0x09]));
        assert!(!eta_coefficients_in_range(&[0x90, 0x00]));
        assert!(!eta_coefficients_in_range(&[0xff]));
    }

    #[test]
    fn sign_rejects_signature_failing_self_verification() {
        let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        let msg: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
        let (mut sk, pk) = keygen_from_seed(&seed);
        // TEST-ONLY corruption of t0 (offset 1550), made in memory so that no
        // import check can reject the key first. With this key and message the
        // deterministic signature would not verify.
        sk.sk[1550] ^= 0x55;
        assert_eq!(
            sk.sign_deterministic(&msg).unwrap_err(),
            Error::InconsistentSigningKey
        );
        for _ in 0..10 {
            match sk.sign(&msg) {
                Ok(sig) => assert!(verify(&pk, &msg, &sig)),
                Err(err) => assert_eq!(err, Error::InconsistentSigningKey),
            }
        }
    }

    #[test]
    fn signing_key_debug_hides_secret() {
        let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        let (sk, pk) = keygen_from_seed(&seed);
        let debug = format!("{sk:?}");
        // K (signing seed) and the start of s1.
        let secret_hex = hex::encode(&sk.sk[RHO_LEN..TR_OFFSET]);
        let s1_hex = hex::encode(&sk.sk[TR_OFFSET + TR_LEN..TR_OFFSET + TR_LEN + 16]);
        assert!(!debug.contains(&secret_hex));
        assert!(!debug.contains(&s1_hex));
        assert!(debug.contains(&format!("{pk:?}")));
    }

    #[test]
    fn hex_helpers() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "0x00abff");
        assert_eq!(strip_hex_prefix("0Xab"), "ab");
        let mut buf = [0u8; 2];
        assert_eq!(
            decode_hex_into("abc", &mut buf, "x"),
            Err(Error::InvalidHex)
        );
        assert_eq!(
            decode_hex_into("zzzz", &mut buf, "x"),
            Err(Error::InvalidHex)
        );
        assert_eq!(
            decode_hex_into("0xaabbcc", &mut buf, "x"),
            Err(invalid_length("x", 2, 3))
        );
        assert_eq!(decode_hex_into("0xAAbb", &mut buf, "x"), Ok(()));
        assert_eq!(buf, [0xaa, 0xbb]);
    }
}
