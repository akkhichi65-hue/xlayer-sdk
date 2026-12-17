# xlayer-ml-dsa

Rust SDK for the XLayer ML-DSA verifier precompile: ML-DSA-65
([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) key generation,
signing, verification, precompile calldata encoding and gas estimation.

Built on Cryspen [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa)
pinned to `=0.0.12`, the same version the chain-side precompile uses. Only the
ML-DSA-65 parameter set is enabled and every operation runs on the portable
implementation, the same code path as the precompile, so SDK signatures and
verification results match the precompile byte-for-byte.

> `libcrux-ml-dsa` is a pre-release and has not been independently audited.
> Re-evaluate the pinned version before mainnet use.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000100` (`ML_DSA_PRECOMPILE_ADDRESS`) |
| Input | `pk(1952) \|\| sig(3309) \|\| msg`, `5261 + len(msg)` bytes (`MIN_INPUT_LEN = 5261`) |
| Message | any length (a 32-byte digest is recommended) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | `9000 + 6 × ceil(len(msg) / 32)` (`BASE_GAS`, `GAS_PER_WORD`, `estimate_gas`; not final); see [Why this gas cost](#why-this-gas-cost) |
| Scheme | pure FIPS 204 `ML-DSA.Verify`, empty context string |

Note the field order `pk || sig || msg` differs from the SLH-DSA precompile
(`pk || msg || sig`).

Constants: `PK_LEN = 1952`, `SK_LEN = 4032`, `SIG_LEN = 3309`, `SEED_LEN = 32`,
`MIN_INPUT_LEN = 5261`, `OUTPUT_LEN = 32`, `BASE_GAS = 9000`, `GAS_PER_WORD = 6`.

## Why this gas cost

The precompile charges **`9000 + 6 × ceil(len(msg) / 32)`** gas per call,
regardless of whether the signature is valid. A 32-byte digest costs 9006.

> **Not final.** These values come from the chain-side precompile spec
> (XLOP-1339). There is no published benchmark behind them yet, unlike the
> SLH-DSA precompile's [`ecrecover`-relative price](../slh-dsa/README.md#why-this-gas-cost).
> The schedule may change before activation. Read `BASE_GAS` / `GAS_PER_WORD`
> from this crate rather than hardcoding them.

- **Base cost.** Most of the work in `ML-DSA.Verify` does not depend on the
  message: decoding the 1952-byte public key and the 3309-byte signature,
  expanding the matrix `A` from `rho`, the NTT-domain products, and the norm
  and hint checks. `BASE_GAS = 9000` covers all of that.
- **Per-word cost.** The message is absorbed only once, by SHAKE256 when
  computing `μ = H(tr || M')`, so the extra cost grows linearly with its
  length. `GAS_PER_WORD = 6` per 32-byte word equals the EVM's per-word
  `KECCAK256` charge.
- **Metered, not flat.** Unlike the SLH-DSA precompile (fixed 7920-byte input),
  the message here has any length, so a flat price would under-charge long
  messages. Hash large data first and sign the 32-byte digest.
- **Never reverts.** As with SLH-DSA, running out of gas is the only failure
  mode, so forward at least `estimate_gas(len(msg))` gas.

## API

| Function | Description |
|---|---|
| `keygen_from_seed(&[u8; 32]) -> (SigningKey, VerifyingKey)` | FIPS 204 `ML-DSA.KeyGen_internal` from the seed `ξ`; deterministic |
| `keygen_from_seed_slice(&[u8])` | same, returns `Error::InvalidLength` on a wrong seed length |
| `generate()` | random keypair from the OS CSPRNG (`getrandom`) |
| `sign(&sk, &[u8]) -> Result<Signature>` | pure `ML-DSA.Sign`, empty context, **hedged** (32-byte `rnd` from the OS CSPRNG) |
| `sign_deterministic(&sk, &[u8]) -> Result<Signature>` | pure `ML-DSA.Sign`, empty context, deterministic (`rnd = 0^32`) |
| `verify(&pk, &[u8], &sig) -> bool` | pure `ML-DSA.Verify`, empty context |
| `verify_bytes(&[u8], &[u8], &[u8]) -> Result<bool>` | `verify` on raw bytes with length checks |
| `encode_verify_input(&pk, &sig, &msg) -> Vec<u8>` | `5261 + len(msg)`-byte precompile calldata |
| `decode_verify_input` / `verify_input` | split / locally verify calldata |
| `estimate_gas(msg_len) -> u64` | precompile gas for a message length (not final) |
| `decode_output(&[u8]) -> Result<bool>` | decode the 32-byte result word |

The context string is always empty and is not exposed. `VerifyingKey` and
`Signature` support `from_bytes`, `from_hex` (optional `0x` prefix),
`as_bytes` and `to_hex`. `SigningKey` supports `to_bytes` / `to_hex` and
`from_bytes(sk, &pk)` / `from_hex(sk, &pk)`: an ML-DSA signing key does not
contain its public key, so importing one needs the public key. Import accepts
a key only if:

1. its `rho` and `tr = SHAKE256(pk, 64)` fields match the public key;
2. every `s1` / `s2` coefficient is in `[-eta, eta]`.

Check 2 keeps `||c * s1||` within `beta`, which the signer's rejection sampling
relies on: a key with out-of-range `s1` coefficients could still produce valid
signatures, and those would leak `s1`. An in-range change to `s1`, `s2` or `t0`
is not detected at import; it is caught when signing, because every signature
is verified before it is returned (see below).

Security properties:

- Signing keys are zeroized on drop; `SigningKey::to_bytes`/`to_hex` return
  `Zeroizing` buffers, and the seed and hedged randomness are held in
  `Zeroizing` buffers. `Debug` for `SigningKey` prints only a public key prefix.
- Random seeds and hedged signing randomness come only from the OS CSPRNG.
- `sign` and `sign_deterministic` verify every signature under the key's
  public key before returning it. A key corrupted in a way the import checks
  cannot see (for example in `t0`), or a fault during signing, gives
  `Error::InconsistentSigningKey` instead of a signature that fails on chain.
  Treat this error as a broken key: reload the key from its seed and do not
  retry. A hedged retry may eventually succeed and hide the corruption.
- Every bad input returns a typed `Error`; nothing panics on malformed input.
  Malformed signatures (bad hint encoding, norm violations) verify as `false`.
- `SigningKey::from_bytes` / `from_hex` reject a signing key that does not
  match its public key or has out-of-range `s1` / `s2` coefficients
  (`Error::InconsistentSigningKey`); see the import checks above.
- `#![forbid(unsafe_code)]` in this crate.
- Never hardcode or commit seeds or signing keys. Store the 32-byte seed in a
  secret manager and restore the keypair with `keygen_from_seed`.

## Usage

```toml
[dependencies]
xlayer-ml-dsa = { git = "https://gitlab.okg.com/github/xlayer-sdk" }
```

Requires Rust 1.94 or newer (needed by the pinned `libcrux` dependencies).

```rust
use xlayer_ml_dsa::{decode_output, encode_verify_input, estimate_gas, generate, sign, verify};

fn main() -> Result<(), xlayer_ml_dsa::Error> {
    // keygen (or `keygen_from_seed(&seed)` with a stored 32-byte seed)
    let (sk, pk) = generate()?;

    // sign any message; a 32-byte digest keeps the gas at 9006
    let msg = [0x42u8; 32];
    let sig = sign(&sk, &msg)?; // hedged; `sign_deterministic` for reproducible output
    assert!(verify(&pk, &msg, &sig));

    // precompile calldata: send to ML_DSA_PRECOMPILE_ADDRESS via eth_call
    let calldata = encode_verify_input(&pk, &sig, &msg);
    assert_eq!(calldata.len(), 5261 + msg.len());
    assert_eq!(estimate_gas(msg.len()), 9006);

    // decode the eth_call result
    let mut result = [0u8; 32];
    result[31] = 1;
    assert!(decode_output(&result)?);
    Ok(())
}
```

### Sign and verify with a private key

`examples/sign_verify.rs` wraps `libcrux-ml-dsa` (pure FIPS 204, empty
context) in two hex-based helpers you can copy into an application. Unlike
SLH-DSA, an ML-DSA signing key does not contain its public key, so importing
the 4032-byte key needs the public key as well:

```rust
use xlayer_ml_dsa::{Error, Signature, SigningKey, VerifyingKey};

/// Sign a message with a hex private key (4032-byte signing key plus its public key).
fn sign_with_private_key(private_key_hex: &str, public_key_hex: &str, msg: &[u8]) -> Result<Signature, Error> {
    let pk = VerifyingKey::from_hex(public_key_hex)?;
    SigningKey::from_hex(private_key_hex, &pk)?.sign(msg) // hedged
}

/// Verify a hex signature with a hex public key (same check as the precompile).
fn verify_signature(public_key_hex: &str, msg: &[u8], signature_hex: &str) -> Result<bool, Error> {
    let pk = VerifyingKey::from_hex(public_key_hex)?;
    Ok(pk.verify(msg, &Signature::from_hex(signature_hex)?))
}
```

The example also accepts the 32-byte key generation seed `ξ` as the private
key (then no public key is needed); `keygen` stores the seed. It doubles as a
small CLI:

```sh
cargo run --example sign_verify                                  # in-memory demo
cargo run --example sign_verify -- keygen seed.hex               # private key seed -> seed.hex (0600), prints public key
export ML_DSA_PRIVATE_KEY="$(cat seed.hex)"                      # private key only via env var, never argv
cargo run --example sign_verify -- sign <MSG_HEX> sig.hex        # writes signature hex (message: any length)
cargo run --example sign_verify -- sign <MSG_HEX> sig.hex <PK_HEX>   # when ML_DSA_PRIVATE_KEY is a 4032-byte key
cargo run --example sign_verify -- verify <PK_HEX> <MSG_HEX> sig.hex # prints valid / invalid
```

### eth_call

The runnable example generates a keypair, signs, builds the calldata and writes
an `eth_call` JSON-RPC body:

```sh
cargo run --example ml_dsa_precompile_call -- call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

Pass the hex-decoded `result` to `decode_output`. Smart contracts can call the
precompile with `staticcall(gas, 0x786c617965720000000000000000000000000100, ...)`
using the same `pk || sig || msg` input. This only works on a network where
the precompile is enabled.

## Development

```sh
cargo +nightly fmt --all
cargo +nightly clippy --all-features --all-targets -- -D warnings
cargo test
```

Tests cover:

- NIST ACVP ML-DSA-65 keyGen (all 25 vectors, through the SDK).
- NIST ACVP ML-DSA-65 sigGen / sigVer, external pure interface. All vectors
  run through the pinned backend with their own context. The empty-context
  vectors also run through the SDK API.
- Wycheproof `mldsa_65_verify_test`: the 203 empty-context vectors run through
  the SDK, the other 7 through the pinned backend.
- Deterministic keygen and signing, hedged signing, and equivalence with
  upstream `libcrux-ml-dsa`.
- Signing key import: rejection of keys with a mismatching `rho` / `tr` or an
  out-of-range `s1` / `s2` coefficient; an in-range corruption of `s1` is
  accepted at import and rejected when signing.
- Tamper detection (message, signature, public key) and rejection of
  non-empty-context signatures.
- Wrong-length errors, the calldata layout and the gas formula.

The vectors in `tests/vectors/` are public test data, not secrets; each file
records its source URL and the SHA-256 of the original download.
