# XLayer PQC Go SDK

A Go module with one package per XLayer post-quantum verifier precompile, mirroring the
[Rust](../rust) SDK: key generation, signing, verification, precompile calldata encoding and
result decoding.

| Package | Directory | Scheme | Precompile |
|---|---|---|---|
| [`mldsa`](./mldsa) | `mldsa/` | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) | `0x786c617965720000000000000000000000000100` |
| [`slhdsa`](./slhdsa) | `slhdsa/` | SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | `0x786c617965720000000000000000000000000101` |

Both packages are thin wrappers over [Cloudflare CIRCL](https://github.com/cloudflare/circl)
v1.6.3 (Go 1.22+). Signing and verification are pure FIPS 204 / FIPS 205 with an **empty
context string**, which is exactly what the precompiles verify. The module has no go-ethereum
dependency; the address constants are plain `[20]byte` and hex strings.

> CIRCL has not been through a FIPS validation or an audit. Re-evaluate the pinned version
> before mainnet use. Go cannot reliably zeroize memory: keep signing keys short-lived and
> keep only the seed in a secret manager.

## Precompile summary

| | ML-DSA-65 | SLH-DSA-SHA2-128s |
|---|---|---|
| Input | `pk(1952) \|\| sig(3309) \|\| msg` (`5261 + len(msg)` bytes) | `pk(32) \|\| msg(32) \|\| sig(7856)` (7920 bytes) |
| Message | any length (a 32-byte digest is recommended) | exactly 32 bytes |
| Output | 32-byte word, `0x..01` valid / `0x..00` invalid | same |
| Gas | `9000 + 6 × ceil(len(msg)/32)` (`EstimateGas`; not final) | 30000 flat (`PrecompileGas`) |
| Seed | 32 bytes (FIPS 204 `ξ`) | 48 bytes (`sk_seed \|\| sk_prf \|\| pk_seed`) |
| Signing key | 4032 bytes (needs its public key to import) | 64 bytes |

The field order differs between the two precompiles. Neither precompile ever reverts: running
out of gas is the only failure, so forward at least the estimated gas. See the
[Rust READMEs](../rust) for the rationale behind the gas schedules.

## API

Each package exports the same shape (`mldsa` shown; differences are noted):

| Function | Description |
|---|---|
| `KeyFromSeed(seed []byte) (*SigningKey, error)` | deterministic key generation (`KeyGen_internal`) |
| `Generate() (*SigningKey, error)` | random key from the OS CSPRNG |
| `SigningKeyFromBytes(sk, pk []byte)` | import a signing key; ML-DSA needs the public key and checks it (`s1` / `s2` coefficients in `[-eta, eta]`, recomputed public key and `tr = SHAKE256(pk, 64)`), SLH-DSA takes only `sk` and recomputes it |
| `(*SigningKey).PublicKey() / Bytes()` | copy of the public key / the secret signing key |
| `(*SigningKey).Sign(msg)` | **hedged** signature (fresh randomness, the FIPS default) |
| `(*SigningKey).SignDeterministic(msg)` | deterministic signature, for tests and reproducible output |
| `Verify(pk, msg, sig) (bool, error)` | same check as the precompile; wrong lengths are an `ErrInvalidLength` error |
| `EncodeVerifyInput` / `DecodeVerifyInput` / `VerifyInput` | build, split and locally verify precompile calldata |
| `DecodeOutput(out []byte) (bool, error)` | read the 32-byte result word |
| `EstimateGas(msgLen int) uint64` | `mldsa` only; `slhdsa` has the flat `PrecompileGas` |

ML-DSA `Sign` / `SignDeterministic` verify every signature under the key's public key before
returning it: a corrupted key the import checks cannot see (for example in `t0`), or a fault
during signing, gives an `ErrInvalidKey` error instead of a signature that fails on chain.
Treat that error as a broken key: reload the key from its seed and do not retry, because a
hedged retry may eventually succeed and hide the corruption. The check verifies against the
public key bytes, so it recomputes `tr` independently of the signing key, like the precompile.
`DecodeVerifyInput` returns slices that alias its input.

`SigningKey.String()` prints only the public key. All failures are typed errors
(`ErrInvalidLength`, `ErrInvalidKey`, `ErrInvalidOutput`); malformed signatures verify as
`false`, nothing panics on bad input.

## Usage

```go
import "gitlab.okg.com/github/xlayer-sdk/pqc/go/mldsa"

key, err := mldsa.Generate() // or mldsa.KeyFromSeed(seed) with a stored 32-byte seed
if err != nil { /* ... */ }

msg := make([]byte, 32) // usually a 32-byte digest
sig, err := key.Sign(msg)

input, err := mldsa.EncodeVerifyInput(key.PublicKey(), sig, msg)
gas := mldsa.EstimateGas(len(msg)) // 9006
// eth_call to mldsa.PrecompileAddress with `input`, then:
// valid, err := mldsa.DecodeOutput(result)
```

```go
import "gitlab.okg.com/github/xlayer-sdk/pqc/go/slhdsa"

key, err := slhdsa.Generate()
sig, err := key.Sign(digest32) // the message must be exactly 32 bytes
input, err := slhdsa.EncodeVerifyInput(key.PublicKey(), digest32, sig) // 7920 bytes
// eth_call to slhdsa.PrecompileAddress with `input`; gas: slhdsa.PrecompileGas
```

Depend on it from another module with a `require` on
`gitlab.okg.com/github/xlayer-sdk/pqc/go` (the module lives in the `pqc/go` subdirectory of
this repository), or vendor the repository as a git submodule and add a `replace`.

## Development

Run from `pqc/go`:

```sh
gofmt -l .
go vet ./...
go test ./... -count=1
```

Tests cover:

- NIST ACVP ML-DSA-65 keyGen (all 25 vectors, signing key included) and sigVer, and the
  Wycheproof `mldsa_65_verify_test` vectors with an empty context. These files are shared
  with the Rust SDK (`../rust/ml-dsa/tests/vectors`), so run the tests from a full checkout.
- NIST ACVP SLH-DSA-SHA2-128s keyGen (10 vectors, `slhdsa/acvp_keygen_vectors_test.go`) and
  vectors produced by the chain-side precompile's own verifier (`slh-dsa 0.2.0-rc.5`), which
  check both seeded public keys and signature verification.
- ML-DSA key import rejects out-of-range `s1` / `s2` coefficients, also for a self-consistent
  key whose public key and `tr` were recomputed from them.
- Deterministic and hedged signing, tamper detection, key import and export, wrong-length
  errors, the calldata layout, `EstimateGas` and `DecodeOutput`.

The vectors are public test data, not secrets.
