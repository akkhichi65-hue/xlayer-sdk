//! Behavioural tests for the public SDK API.
//!
//! All seeds in this file are TEST-ONLY fixtures, never use them for real keys.

use std::sync::OnceLock;

use libcrux_ml_dsa::ml_dsa_65;
use xlayer_ml_dsa::{
    decode_output, decode_verify_input, encode_output, encode_verify_input, estimate_gas, generate,
    keygen_from_seed, keygen_from_seed_slice, sign, sign_deterministic, verify, verify_bytes,
    verify_input, Error, Signature, SigningKey, VerifyingKey, BASE_GAS, GAS_PER_WORD,
    MIN_INPUT_LEN, ML_DSA_PRECOMPILE_ADDRESS, ML_DSA_PRECOMPILE_ADDRESS_HEX, OUTPUT_LEN, PK_LEN,
    SEED_LEN, SIG_LEN, SK_LEN,
};

/// TEST-ONLY seed: bytes 0x00..0x1f.
fn test_seed() -> [u8; SEED_LEN] {
    core::array::from_fn(|i| i as u8)
}

/// TEST-ONLY message: bytes 0xa0..0xbf (a 32-byte "digest").
fn test_msg() -> [u8; 32] {
    core::array::from_fn(|i| 0xa0 + i as u8)
}

struct Fixture {
    sk: SigningKey,
    pk: VerifyingKey,
    sig: Signature,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (sk, pk) = keygen_from_seed(&test_seed());
        let sig = sign_deterministic(&sk, &test_msg()).unwrap();
        Fixture { sk, pk, sig }
    })
}

fn len_err(what: &'static str, expected: usize, actual: usize) -> Error {
    Error::InvalidLength {
        what,
        expected,
        actual,
    }
}

#[test]
fn constants() {
    assert_eq!(PK_LEN, 1952);
    assert_eq!(SK_LEN, 4032);
    assert_eq!(SIG_LEN, 3309);
    assert_eq!(SEED_LEN, 32);
    assert_eq!(MIN_INPUT_LEN, 5261);
    assert_eq!(OUTPUT_LEN, 32);
    assert_eq!(BASE_GAS, 9000);
    assert_eq!(GAS_PER_WORD, 6);
    assert_eq!(
        ML_DSA_PRECOMPILE_ADDRESS_HEX,
        "0x786c617965720000000000000000000000000100"
    );
    assert_eq!(
        format!("0x{}", hex::encode(ML_DSA_PRECOMPILE_ADDRESS)),
        ML_DSA_PRECOMPILE_ADDRESS_HEX
    );
    assert_eq!(&ML_DSA_PRECOMPILE_ADDRESS[..6], b"xlayer");
}

#[test]
fn keygen_is_deterministic() {
    let (sk1, pk1) = keygen_from_seed(&test_seed());
    let (sk2, pk2) = keygen_from_seed(&test_seed());
    assert_eq!(pk1, pk2);
    assert_eq!(*sk1.to_bytes(), *sk2.to_bytes());
    assert_eq!(sk1.verifying_key(), pk1);
    assert_eq!(SigningKey::from_seed(&test_seed()).verifying_key(), pk1);

    let (sk3, pk3) = keygen_from_seed_slice(&test_seed()).unwrap();
    assert_eq!(pk3, pk1);
    assert_eq!(*sk3.to_bytes(), *sk1.to_bytes());

    // FIPS 204 layout: PK = rho || t1, SK = rho || K || tr || ...
    let sk_bytes = sk1.to_bytes();
    assert_eq!(&sk_bytes[..32], &pk1.as_bytes()[..32]);

    let mut other = test_seed();
    other[0] ^= 1;
    assert_ne!(keygen_from_seed(&other).1, pk1);
}

#[test]
fn keygen_rejects_wrong_seed_length() {
    for len in [0, 1, SEED_LEN - 1, SEED_LEN + 1, 48, 64] {
        let err = keygen_from_seed_slice(&vec![7u8; len]).unwrap_err();
        assert_eq!(err, len_err("seed", SEED_LEN, len));
    }
}

#[test]
fn generate_uses_fresh_randomness() {
    let (sk1, pk1) = generate().unwrap();
    let (_, pk2) = generate().unwrap();
    assert_ne!(pk1, pk2);
    assert_eq!(sk1.verifying_key(), pk1);
    assert_ne!(SigningKey::generate().unwrap().verifying_key(), pk1);
}

#[test]
fn sign_verify_round_trip() {
    let f = fixture();
    assert_eq!(f.sig.as_bytes().len(), SIG_LEN);
    assert!(verify(&f.pk, &test_msg(), &f.sig));
    assert!(f.pk.verify(&test_msg(), &f.sig));
    assert!(verify_bytes(f.pk.as_bytes(), &test_msg(), f.sig.as_ref()).unwrap());
}

#[test]
fn sign_verify_any_message_length() {
    let f = fixture();
    for len in [0usize, 1, 31, 32, 33, 64, 1000, 4096] {
        let msg: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let hedged = sign(&f.sk, &msg).unwrap();
        let det = f.sk.sign_deterministic(&msg).unwrap();
        assert!(verify(&f.pk, &msg, &hedged), "hedged, len {len}");
        assert!(verify(&f.pk, &msg, &det), "deterministic, len {len}");
        let mut longer = msg.clone();
        longer.push(0);
        assert!(!verify(&f.pk, &longer, &det), "appended byte, len {len}");
        if len > 0 {
            assert!(
                !verify(&f.pk, &msg[..len - 1], &det),
                "truncated, len {len}"
            );
        }
    }
}

#[test]
fn deterministic_signing_is_reproducible() {
    let f = fixture();
    assert_eq!(f.sk.sign_deterministic(&test_msg()).unwrap(), f.sig);
    assert_eq!(sign_deterministic(&f.sk, &test_msg()).unwrap(), f.sig);
    // A key restored from the same seed signs identically.
    let (sk, _) = keygen_from_seed(&test_seed());
    assert_eq!(sign_deterministic(&sk, &test_msg()).unwrap(), f.sig);
}

#[test]
fn hedged_signing_verifies_and_is_randomized() {
    let f = fixture();
    let s1 = sign(&f.sk, &test_msg()).unwrap();
    let s2 = f.sk.sign(&test_msg()).unwrap();
    assert_ne!(s1, s2);
    assert_ne!(s1, f.sig);
    assert!(verify(&f.pk, &test_msg(), &s1));
    assert!(verify(&f.pk, &test_msg(), &s2));
}

#[test]
fn matches_upstream_pure_ml_dsa_with_empty_context() {
    let f = fixture();
    let upstream_sk = ml_dsa_65::MLDSA65SigningKey::new(*f.sk.to_bytes());
    let upstream_pk = ml_dsa_65::MLDSA65VerificationKey::new(*f.pk.as_bytes());

    // Deterministic pure ML-DSA.Sign, empty context, via the portable and the
    // default (multiplexing) upstream entry points.
    let portable = ml_dsa_65::portable::sign(&upstream_sk, &test_msg(), b"", [0u8; 32]).unwrap();
    assert_eq!(portable.as_ref(), f.sig.as_bytes());
    let default = ml_dsa_65::sign(&upstream_sk, &test_msg(), b"", [0u8; 32]).unwrap();
    assert_eq!(default.as_ref(), f.sig.as_bytes());

    // Upstream verify (pure, empty context) accepts the SDK signature.
    let parsed = ml_dsa_65::MLDSA65Signature::new(*f.sig.as_bytes());
    assert!(ml_dsa_65::portable::verify(&upstream_pk, &test_msg(), b"", &parsed).is_ok());
}

#[test]
fn non_empty_context_signature_is_rejected() {
    // The precompile only supports the empty context, so a signature made
    // with any other context must not verify.
    let f = fixture();
    let upstream_sk = ml_dsa_65::MLDSA65SigningKey::new(*f.sk.to_bytes());
    let with_ctx =
        ml_dsa_65::portable::sign(&upstream_sk, &test_msg(), b"xlayer", [0u8; 32]).unwrap();
    let sig = Signature::from_bytes(with_ctx.as_ref()).unwrap();
    assert!(!verify(&f.pk, &test_msg(), &sig));
}

#[test]
fn tampered_message_fails() {
    let f = fixture();
    for (byte, bit) in [(0, 0), (15, 3), (31, 7)] {
        let mut msg = test_msg();
        msg[byte] ^= 1 << bit;
        assert!(!verify(&f.pk, &msg, &f.sig));
    }
    assert!(!verify(&f.pk, &[], &f.sig));
}

#[test]
fn tampered_signature_fails() {
    let f = fixture();
    // Commitment hash c~ (0..48), response z, and hint h (last 61 bytes).
    for pos in [0, 47, 48, 1000, 3000, SIG_LEN - 62, SIG_LEN - 1] {
        let mut bytes = *f.sig.as_bytes();
        bytes[pos] ^= 0x01;
        let sig = Signature::from_bytes(&bytes).unwrap();
        assert!(!verify(&f.pk, &test_msg(), &sig), "flip at {pos}");
    }
}

#[test]
fn malformed_signature_is_invalid_not_a_panic() {
    let f = fixture();
    // Hint section with out-of-range / non-monotonic indices.
    let mut bytes = *f.sig.as_bytes();
    for b in &mut bytes[SIG_LEN - 61..] {
        *b = 0xff;
    }
    let sig = Signature::from_bytes(&bytes).unwrap();
    assert!(!verify(&f.pk, &test_msg(), &sig));

    for fill in [0x00u8, 0xff] {
        let sig = Signature::from_bytes(&[fill; SIG_LEN]).unwrap();
        assert!(!verify(&f.pk, &test_msg(), &sig));
        assert_eq!(
            verify_bytes(f.pk.as_bytes(), &test_msg(), &[fill; SIG_LEN]),
            Ok(false)
        );
    }
}

#[test]
fn tampered_public_key_fails() {
    let f = fixture();
    // rho and t1.
    for pos in [0, 31, 32, 1000, PK_LEN - 1] {
        let mut bytes = *f.pk.as_bytes();
        bytes[pos] ^= 0x80;
        let pk = VerifyingKey::from_bytes(&bytes).unwrap();
        assert!(!verify(&pk, &test_msg(), &f.sig), "flip at {pos}");
    }
    let (_, other_pk) = keygen_from_seed(&[0x55; SEED_LEN]);
    assert!(!verify(&other_pk, &test_msg(), &f.sig));
}

#[test]
fn wrong_lengths_are_typed_errors() {
    let f = fixture();
    let pk = f.pk.as_bytes();
    let msg = test_msg();
    let sig = f.sig.as_bytes();

    assert_eq!(
        verify_bytes(&pk[..PK_LEN - 1], &msg, sig),
        Err(len_err("public key", PK_LEN, PK_LEN - 1))
    );
    assert_eq!(
        verify_bytes(&[pk.as_slice(), &[0]].concat(), &msg, sig),
        Err(len_err("public key", PK_LEN, PK_LEN + 1))
    );
    assert_eq!(
        verify_bytes(pk, &msg, &sig[..SIG_LEN - 1]),
        Err(len_err("signature", SIG_LEN, SIG_LEN - 1))
    );
    assert_eq!(
        verify_bytes(pk, &msg, &[sig.as_slice(), &[0]].concat()),
        Err(len_err("signature", SIG_LEN, SIG_LEN + 1))
    );
    assert_eq!(
        Signature::from_bytes(&[]).unwrap_err(),
        len_err("signature", SIG_LEN, 0)
    );
    assert_eq!(
        VerifyingKey::from_bytes(&[]).unwrap_err(),
        len_err("public key", PK_LEN, 0)
    );
    assert_eq!(
        SigningKey::from_bytes(&[0u8; SK_LEN - 1], &f.pk).unwrap_err(),
        len_err("signing key", SK_LEN, SK_LEN - 1)
    );
}

#[test]
fn signing_key_bytes_round_trip_and_consistency_check() {
    let f = fixture();
    let bytes = f.sk.to_bytes();
    let parsed = SigningKey::from_bytes(bytes.as_ref(), &f.pk).unwrap();
    assert_eq!(*parsed.to_bytes(), *bytes);
    assert_eq!(parsed.verifying_key(), f.pk);
    assert_eq!(parsed.sign_deterministic(&test_msg()).unwrap(), f.sig);

    // rho (offset 0) or tr (offset 64..128) no longer matches the public key.
    for pos in [0, 31, 64, 127] {
        let mut corrupted = *bytes;
        corrupted[pos] ^= 1;
        assert_eq!(
            SigningKey::from_bytes(&corrupted, &f.pk).unwrap_err(),
            Error::InconsistentSigningKey,
            "flip at {pos}"
        );
    }
    let (_, other_pk) = keygen_from_seed(&[0x55; SEED_LEN]);
    assert_eq!(
        SigningKey::from_bytes(bytes.as_ref(), &other_pk).unwrap_err(),
        Error::InconsistentSigningKey
    );
}

/// Offset of `s1` in the signing key (`rho(32) || K(32) || tr(64) || s1 || s2 || t0`).
const S1_OFFSET: usize = 128;
/// Offset of `s2`: `s1` is 5 polynomials of 256 4-bit coefficients.
const S2_OFFSET: usize = S1_OFFSET + 5 * 128;

/// Replaces the low 4-bit coefficient of `byte` with another in-range value.
fn bump_low_coefficient(byte: u8) -> u8 {
    (byte & 0xf0) | (((byte & 0x0f) + 1) % 9)
}

/// A named way to corrupt one signing key byte at a given offset.
type Corruption = (&'static str, usize, fn(u8) -> u8);

#[test]
fn signing_key_import_rejects_out_of_range_coefficients() {
    let f = fixture();
    let bytes = f.sk.to_bytes();
    let cases: [Corruption; 4] = [
        ("s1 low nibble out of range", S1_OFFSET, |b| b | 0x0f),
        ("s1 last high nibble out of range", S2_OFFSET - 1, |b| {
            b | 0xf0
        }),
        ("s2 low nibble out of range", S2_OFFSET, |b| b | 0x0f),
        ("s2 last byte out of range", S2_OFFSET + 6 * 128 - 1, |b| {
            b | 0xf0
        }),
    ];
    for (name, pos, corrupt) in cases {
        let mut corrupted = *bytes;
        corrupted[pos] = corrupt(corrupted[pos]);
        assert_ne!(
            corrupted[pos], bytes[pos],
            "{name}: test must change the key"
        );
        assert_eq!(
            SigningKey::from_bytes(&corrupted, &f.pk).unwrap_err(),
            Error::InconsistentSigningKey,
            "{name}"
        );
        assert_eq!(
            SigningKey::from_hex(&hex::encode(corrupted), &f.pk).unwrap_err(),
            Error::InconsistentSigningKey,
            "{name} (hex)"
        );
    }
}

/// An in-range change to `s1` passes the import checks; signing catches it,
/// because every signature is verified before it is returned.
#[test]
fn in_range_s1_corruption_is_caught_when_signing() {
    let f = fixture();
    let bytes = f.sk.to_bytes();
    for (name, pos) in [
        ("s1 first byte", S1_OFFSET),
        ("s1 last byte", S2_OFFSET - 1),
    ] {
        let mut corrupted = *bytes;
        corrupted[pos] = bump_low_coefficient(corrupted[pos]);
        assert_ne!(
            corrupted[pos], bytes[pos],
            "{name}: test must change the key"
        );
        let sk = SigningKey::from_bytes(&corrupted, &f.pk).unwrap();
        assert_eq!(
            sk.sign_deterministic(&test_msg()).unwrap_err(),
            Error::InconsistentSigningKey,
            "{name} (deterministic)"
        );
        assert_eq!(
            sk.sign(&test_msg()).unwrap_err(),
            Error::InconsistentSigningKey,
            "{name} (hedged)"
        );
    }
}

#[test]
fn signing_key_import_accepts_every_generated_key() {
    for _ in 0..16 {
        let (sk, pk) = generate().unwrap();
        let parsed = SigningKey::from_bytes(sk.to_bytes().as_ref(), &pk).unwrap();
        let sig = parsed.sign(&test_msg()).unwrap();
        assert!(verify(&pk, &test_msg(), &sig));
    }
}

#[test]
fn hex_round_trips() {
    let f = fixture();

    let pk_hex = f.pk.to_hex();
    assert!(pk_hex.starts_with("0x") && pk_hex.len() == 2 + 2 * PK_LEN);
    assert_eq!(VerifyingKey::from_hex(&pk_hex).unwrap(), f.pk);
    assert_eq!(
        VerifyingKey::from_hex(&pk_hex[2..].to_uppercase()).unwrap(),
        f.pk
    );
    assert_eq!(f.pk.to_string(), pk_hex);

    let sk_hex = f.sk.to_hex();
    assert_eq!(sk_hex.len(), 2 + 2 * SK_LEN);
    assert_eq!(
        *SigningKey::from_hex(&sk_hex, &f.pk).unwrap().to_bytes(),
        *f.sk.to_bytes()
    );

    let sig_hex = f.sig.to_hex();
    assert_eq!(sig_hex.len(), 2 + 2 * SIG_LEN);
    assert_eq!(Signature::from_hex(&sig_hex).unwrap(), f.sig);

    assert_eq!(
        VerifyingKey::from_hex(&"zz".repeat(PK_LEN)).unwrap_err(),
        Error::InvalidHex
    );
    assert_eq!(
        SigningKey::from_hex("0x0", &f.pk).unwrap_err(),
        Error::InvalidHex
    );
    assert_eq!(
        Signature::from_hex("0x00").unwrap_err(),
        len_err("signature", SIG_LEN, 1)
    );
}

#[test]
fn debug_output_contains_no_key_material() {
    let f = fixture();
    let debug = format!("{:?}", f.sk);
    let sk_bytes = f.sk.to_bytes();
    // K and the first bytes of s1, s2 and t0 never appear.
    for range in [32..64, 128..160, 768..800, 1536..1568, SK_LEN - 32..SK_LEN] {
        assert!(
            !debug.contains(&hex::encode(&sk_bytes[range.clone()])),
            "{range:?}"
        );
    }
    assert!(debug.starts_with("SigningKey {"));
    assert!(debug.len() < 128, "{debug}");

    let sig_debug = format!("{:?}", f.sig);
    assert!(sig_debug.len() < 64, "{sig_debug}");
}

#[test]
fn encode_verify_input_layout() {
    let f = fixture();
    let msg = test_msg();
    let input = encode_verify_input(&f.pk, &f.sig, &msg);
    assert_eq!(input.len(), MIN_INPUT_LEN + msg.len());
    assert_eq!(input.len(), 5261 + 32);
    assert_eq!(&input[..PK_LEN], f.pk.as_bytes());
    assert_eq!(&input[PK_LEN..PK_LEN + SIG_LEN], f.sig.as_bytes());
    assert_eq!(&input[MIN_INPUT_LEN..], &msg);

    let (pk, sig, decoded_msg) = decode_verify_input(&input).unwrap();
    assert_eq!(
        (pk, sig, decoded_msg),
        (f.pk.clone(), f.sig.clone(), &msg[..])
    );

    assert!(verify_input(&input).unwrap());
    for pos in [0, PK_LEN, MIN_INPUT_LEN, input.len() - 1] {
        let mut tampered = input.clone();
        tampered[pos] ^= 1;
        assert!(!verify_input(&tampered).unwrap(), "flip at {pos}");
    }
    let mut longer = input.clone();
    longer.push(0);
    assert!(!verify_input(&longer).unwrap());
}

#[test]
fn encode_verify_input_variable_message() {
    let f = fixture();
    for len in [0usize, 1, 33, 500] {
        let msg = vec![0x5a; len];
        let sig = sign(&f.sk, &msg).unwrap();
        let input = encode_verify_input(&f.pk, &sig, &msg);
        assert_eq!(input.len(), 5261 + len);
        let (_, _, decoded) = decode_verify_input(&input).unwrap();
        assert_eq!(decoded, &msg[..]);
        assert!(verify_input(&input).unwrap(), "len {len}");
    }
}

#[test]
fn decode_verify_input_rejects_short_input() {
    for len in [0, 1, PK_LEN, MIN_INPUT_LEN - 1] {
        let err = Error::InputTooShort {
            min: MIN_INPUT_LEN,
            actual: len,
        };
        assert_eq!(decode_verify_input(&vec![0u8; len]).unwrap_err(), err);
        assert_eq!(verify_input(&vec![0u8; len]), Err(err));
    }
    // Exactly pk || sig is a well-formed call with an empty message.
    assert_eq!(verify_input(&[0u8; MIN_INPUT_LEN]), Ok(false));
}

#[test]
fn gas_formula() {
    assert_eq!(estimate_gas(0), 9000);
    assert_eq!(estimate_gas(1), 9006);
    assert_eq!(estimate_gas(31), 9006);
    assert_eq!(estimate_gas(32), 9006);
    assert_eq!(estimate_gas(33), 9012);
    assert_eq!(estimate_gas(64), 9012);
    assert_eq!(estimate_gas(65), 9018);
    assert_eq!(estimate_gas(1024), 9000 + 6 * 32);
    for len in [0usize, 5, 100, 12345] {
        assert_eq!(
            estimate_gas(len),
            BASE_GAS + GAS_PER_WORD * (len as u64).div_ceil(32)
        );
    }
    // Never panics or wraps.
    assert!(estimate_gas(usize::MAX) > BASE_GAS);
}

#[test]
fn decode_output_word() {
    let mut valid = [0u8; 32];
    valid[31] = 1;
    assert_eq!(encode_output(true), valid);
    assert_eq!(encode_output(false), [0u8; 32]);
    assert_eq!(decode_output(&valid), Ok(true));
    assert_eq!(decode_output(&[0u8; 32]), Ok(false));

    let mut two = [0u8; 32];
    two[31] = 2;
    assert_eq!(decode_output(&two), Err(Error::InvalidOutput));
    let mut high = valid;
    high[0] = 1;
    assert_eq!(decode_output(&high), Err(Error::InvalidOutput));

    for len in [0, 1, 31, 33, 64] {
        assert_eq!(
            decode_output(&vec![0u8; len]),
            Err(len_err("precompile output", OUTPUT_LEN, len))
        );
    }
}
