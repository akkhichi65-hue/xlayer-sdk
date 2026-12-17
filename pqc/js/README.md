# xlayer-pqc (JavaScript)

JavaScript SDK for the XLayer post-quantum verifier precompiles. Each scheme is a
subpath entry point of the `xlayer-pqc` package:

| Entry point | Scheme | Rust counterpart |
|---|---|---|
| `xlayer-pqc/slh-dsa` | SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | [`xlayer-slh-dsa`](../rust/slh-dsa) |
| `xlayer-pqc/ml-dsa` | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) | [`xlayer-ml-dsa`](../rust/ml-dsa) |

- ESM only, Node.js >= 20.19 (also runs in browsers with WebCrypto).
- Built on [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  pinned to `0.7.1` (pure TypeScript, audited); `xlayer-pqc/ml-dsa` also uses
  `@noble/hashes` `2.4.0` (SHAKE256, already a dependency of noble).
- TypeScript declarations included.

# `xlayer-pqc/slh-dsa`

SLH-DSA-SHA2-128s key generation, signing, verification and precompile calldata
encoding. Keys, deterministic signatures and calldata are **byte-for-byte
identical** to the Rust SDK, which uses the same `slh-dsa` version as the chain.
The tests pin the Rust SDK's deterministic signature digest and the NIST ACVP
keyGen vectors.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000101` (`SLH_DSA_PRECOMPILE_ADDRESS_HEX`) |
| Input | `pk(32) \|\| msg(32) \|\| sig(7856)` = 7920 bytes (`INPUT_LEN`) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | 30000 flat (`SLH_DSA_PRECOMPILE_GAS`); see the [Rust README](../rust/slh-dsa/README.md#why-this-gas-cost) |
| Scheme | pure FIPS 205 `slh-verify`, empty context string |

Constants: `PK_LEN = 32`, `SK_LEN = 64`, `MSG_LEN = 32`, `SEED_LEN = 48`,
`SIG_LEN = 7856`, `INPUT_LEN = 7920`, `OUTPUT_LEN = 32`.

## API

All byte inputs and outputs are `Uint8Array`. The argument order follows the
Rust SDK (`sign(secretKey, msg)`), not noble's (`sign(msg, secretKey)`).

| Function | Description | Rust equivalent |
|---|---|---|
| `keygenFromSeed(seed48) -> { secretKey, publicKey }` | FIPS 205 `slh_keygen_internal` from `sk_seed(16) \|\| sk_prf(16) \|\| pk_seed(16)`; deterministic | `keygen_from_seed` |
| `generate()` | random keypair from the platform CSPRNG | `generate` |
| `getPublicKey(secretKey)` | public key of a 64-byte signing key, consistency-checked | `SigningKey::from_bytes` + `verifying_key` |
| `sign(secretKey, msg32)` | pure `slh-sign`, empty context, **hedged** (16-byte `addrnd` from the CSPRNG, the FIPS 205 default) | `sign` |
| `signDeterministic(secretKey, msg32)` | pure `slh-sign`, empty context, deterministic (`opt_rand = pk_seed`) | `sign_deterministic` |
| `verify(publicKey, msg32, sig) -> boolean` | pure `slh-verify`, empty context | `verify_bytes` |
| `encodeVerifyInput(publicKey, msg, sig)` | 7920-byte precompile calldata | `encode_verify_input` |
| `decodeVerifyInput(input)` / `verifyInput(input)` | split (into copies) / locally verify calldata | `decode_verify_input` / `verify_input` |
| `encodeOutput(bool)` / `decodeOutput(bytes \| hex)` | 32-byte result word; `decodeOutput` also takes the `eth_call` hex `result` | `encode_output` / `decode_output` |
| `ethCallRequest(input) -> { to, data }` | `eth_call` transaction object for the precompile | — |
| `toHex(bytes)` / `fromHex(hex, expectedLen?)` | `0x`-prefixed hex helpers | `to_hex` / `from_hex` |

Errors: every malformed input throws `SlhDsaError` with a `code` that mirrors
the Rust `Error` enum: `INVALID_LENGTH` (with `what`, `expected`, `actual`),
`INVALID_TYPE`, `INVALID_HEX`, `INCONSISTENT_SIGNING_KEY` and `INVALID_OUTPUT`.
A well-formed but invalid signature makes `verify` return `false`; it never
throws for that.

Security notes:

- `sign`, `signDeterministic` and `getPublicKey` recompute the public key from the
  seeds and reject a signing key whose embedded `pk_root` does not match, as
  the Rust SDK's `SigningKey::from_bytes` does. noble alone would sign with a
  bad key and produce signatures that never verify. The check costs one keygen
  (~120 ms) per call.
- Hedged signing is the default (FIPS 205 recommends it). Use
  `signDeterministic` for tests and reproducible output. Both verify the same
  way on chain.
- The SDK never modifies the caller's byte arrays, including a Node.js
  `Buffer` (whose `slice` returns a shared view) or a view into a larger
  buffer. `getPublicKey` and `decodeVerifyInput` return copies, so later
  changes to the signing key or the calldata do not affect them.
- The SDK zeroes its own temporary copies of seeds and randomness. JS cannot
  guarantee memory wiping; call `secretKey.fill(0)` when you no longer need a key.
- Never hardcode or commit seeds or signing keys. Load the 48-byte seed (or
  64-byte signing key) from a secret manager or environment variable.

## Usage

The package is not published to npm. Install it from a checkout of this repo:

```sh
npm install /path/to/xlayer-sdk/pqc/js
```

```js
import { createHash } from 'node:crypto';
import { decodeOutput, encodeVerifyInput, ethCallRequest, generate, sign, verify } from 'xlayer-pqc/slh-dsa';

// keygen (or `keygenFromSeed(seed)` with a stored 48-byte seed)
const { secretKey, publicKey } = generate();

// sign a 32-byte digest
const msg = new Uint8Array(createHash('sha256').update('hello xlayer').digest());
const sig = sign(secretKey, msg); // hedged; signDeterministic for reproducible output
console.log(verify(publicKey, msg, sig)); // true

// precompile calldata, sent via eth_call
const calldata = encodeVerifyInput(publicKey, msg, sig); // 7920 bytes
const result = await provider.send('eth_call', [ethCallRequest(calldata), 'latest']);
console.log(decodeOutput(result)); // true
```

Smart contracts can call the precompile with
`staticcall(gas, 0x786c617965720000000000000000000000000101, ...)` using the
same 7920-byte input. Forward at least 30,000 gas.

### Verify against a node (e.g. devnet)

The example signs with the JS SDK and writes the `eth_call` body for the
precompile; the node's answer is the real end-to-end check:

```sh
node examples/slh-dsa-precompile-call.mjs call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

A `result` of `0x…01` means the chain accepted the JS signature. `0x…00` means
it was rejected. An empty `0x` usually means the precompile is not active on
that node.

# `xlayer-pqc/ml-dsa`

ML-DSA-65 key generation, signing, verification, precompile calldata encoding
and gas estimation. Keys, deterministic signatures and calldata are
**byte-for-byte identical** to the Rust SDK, which uses the same `libcrux-ml-dsa`
version as the chain. The tests pin the Rust SDK's public key and signature
digests and run the NIST ACVP keyGen / sigGen / sigVer and Wycheproof vectors.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000100` (`ML_DSA_PRECOMPILE_ADDRESS_HEX`) |
| Input | `pk(1952) \|\| sig(3309) \|\| msg`, `5261 + msg.length` bytes (`MIN_INPUT_LEN = 5261`) |
| Message | any length (a 32-byte digest is recommended: fixed gas 9006) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | `9000 + 6 × ceil(msg.length / 32)` (`BASE_GAS`, `GAS_PER_WORD`, `estimateGas`; not final) |
| Scheme | pure FIPS 204 `ML-DSA.Verify`, empty context string |

Note the field order `pk || sig || msg` differs from SLH-DSA (`pk || msg || sig`).

Constants: `PK_LEN = 1952`, `SK_LEN = 4032`, `SIG_LEN = 3309`, `SEED_LEN = 32`,
`MIN_INPUT_LEN = 5261`, `OUTPUT_LEN = 32`, `BASE_GAS = 9000`, `GAS_PER_WORD = 6`.

## API

All byte inputs and outputs are `Uint8Array`. The argument order follows the
Rust SDK (`sign(secretKey, msg)`), not noble's (`sign(msg, secretKey)`).

| Function | Description | Rust equivalent |
|---|---|---|
| `keygenFromSeed(seed32) -> { secretKey, publicKey }` | FIPS 204 `ML-DSA.KeyGen_internal` from the seed ξ; deterministic | `keygen_from_seed` |
| `generate()` | random keypair from the platform CSPRNG | `generate` |
| `getPublicKey(secretKey)` | public key of a 4032-byte signing key, consistency-checked | `SigningKey::from_bytes` + `verifying_key` |
| `sign(secretKey, msg)` | pure `ML-DSA.Sign`, empty context, **hedged** (32-byte `rnd` from the CSPRNG); messages of any length | `sign` |
| `signDeterministic(secretKey, msg)` | pure `ML-DSA.Sign`, empty context, deterministic (`rnd = 0^32`) | `sign_deterministic` |
| `verify(publicKey, msg, sig) -> boolean` | pure `ML-DSA.Verify`, empty context | `verify_bytes` |
| `encodeVerifyInput(publicKey, sig, msg)` | `5261 + msg.length`-byte precompile calldata | `encode_verify_input` |
| `decodeVerifyInput(input)` / `verifyInput(input)` | split (into copies) / locally verify calldata | `decode_verify_input` / `verify_input` |
| `estimateGas(msgLen)` | precompile gas (not final) | `estimate_gas` |
| `encodeOutput(bool)` / `decodeOutput(bytes \| hex)` | 32-byte result word; `decodeOutput` also takes the `eth_call` hex `result` | `encode_output` / `decode_output` |
| `ethCallRequest(input) -> { to, data }` | `eth_call` transaction object for the precompile | — |
| `precompileAddress()`, `toHex(bytes)` / `fromHex(hex, expectedLen?)` | address bytes, `0x`-prefixed hex helpers | — |

The context string is always empty and is not exposed.

Errors: every malformed input throws `MlDsaError` with a `code` that mirrors
the Rust `Error` enum:

- `INVALID_LENGTH`, with `what`, `expected` and `actual`
- `INPUT_TOO_SHORT`, with `min` and `actual`
- `INVALID_TYPE`, `INVALID_HEX`, `INCONSISTENT_SIGNING_KEY` and `INVALID_OUTPUT`

A well-formed but invalid signature (including a bad hint encoding or a norm
violation) makes `verify` return `false`; it never throws for that.

Security notes:

- An ML-DSA signing key does not contain its public key. `sign`,
  `signDeterministic` and `getPublicKey` recompute it from `rho`, `s1` and `s2`.
  They reject a malformed key, or one whose `rho` or `tr = SHAKE256(pk, 64)`
  does not match; noble alone would sign with a bad key. The check costs
  about 1.5 ms per call (signing itself is about 12 ms). The Rust SDK's
  `SigningKey::from_bytes` rejects a mismatching `rho` / `tr` and
  out-of-range `s1` / `s2` coefficients at import; an in-range corruption of
  `s1` is caught when signing, since both SDKs verify every signature before
  returning it. Neither SDK is guaranteed to detect a change that still yields
  valid signatures, such as a change to `K` or an in-range change to `s2` or
  `t0`.
- Hedged signing is the default (FIPS 204 recommends it). Use
  `signDeterministic` for tests and reproducible output.
- `sign` and `signDeterministic` verify every signature under the key's public
  key before returning it. A key corrupted in a way the check above cannot see
  (for example in `t0`), or a fault during signing, throws
  `INCONSISTENT_SIGNING_KEY` instead of returning a signature that fails on
  chain. This adds one verification (a few ms) per signature. Treat the error
  as a broken key: reload the key from its seed and do not retry, because a
  hedged retry may eventually succeed and hide the corruption.
- `decodeVerifyInput` returns copies, also for a Node.js `Buffer` input.
- The SDK zeroes its own copies of seeds and randomness. JS cannot guarantee
  memory wiping; call `secretKey.fill(0)` when you no longer need a key.
- Never hardcode or commit seeds or signing keys. Store the 32-byte seed in a
  secret manager and restore the keypair with `keygenFromSeed`.

## Usage

```js
import { createHash } from 'node:crypto';
import { decodeOutput, encodeVerifyInput, estimateGas, ethCallRequest, generate, sign, verify } from 'xlayer-pqc/ml-dsa';

// keygen (or `keygenFromSeed(seed)` with a stored 32-byte seed)
const { secretKey, publicKey } = generate();

// sign any message; a 32-byte digest keeps the gas at 9006
const msg = new Uint8Array(createHash('sha3-256').update('hello xlayer').digest());
const sig = sign(secretKey, msg); // hedged; signDeterministic for reproducible output
console.log(verify(publicKey, msg, sig)); // true

// precompile calldata, sent via eth_call
const calldata = encodeVerifyInput(publicKey, sig, msg); // 5293 bytes
console.log(estimateGas(msg.length)); // 9006
const result = await provider.send('eth_call', [ethCallRequest(calldata), 'latest']);
console.log(decodeOutput(result)); // true
```

Smart contracts can call the precompile with
`staticcall(gas, 0x786c617965720000000000000000000000000100, ...)` using the
same `pk || sig || msg` input.

### Verify against a node (e.g. devnet)

```sh
node examples/ml-dsa-precompile-call.mjs --json > call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

A `result` of `0x…01` means the chain accepted the signature. `0x…00` means it
was rejected. An empty `0x` usually means the precompile is not active on that
node.

## Development

```sh
npm ci
npm test
```

The ML-DSA tests reuse the public vectors of the Rust SDK
(`../rust/ml-dsa/tests/vectors`).
