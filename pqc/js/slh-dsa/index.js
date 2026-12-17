/**
 * SLH-DSA-SHA2-128s (FIPS 205) SDK for the XLayer SLH-DSA verifier precompile.
 *
 * JavaScript port of the `xlayer-slh-dsa` Rust crate (`../../rust/slh-dsa`), built on
 * `@noble/post-quantum`. Keys, signatures and calldata are byte-for-byte
 * identical to the Rust SDK (the tests pin the Rust SDK's deterministic
 * signature digest).
 *
 * - `keygenFromSeed` / `generate` create a keypair.
 * - `sign` produces a 7856-byte signature over a 32-byte message using pure
 *   FIPS 205 `slh-sign` with an empty context string and the hedged variant
 *   (fresh randomness per signature, the FIPS 205 default);
 *   `signDeterministic` is the deterministic variant (`opt_rand = pk_seed`).
 * - `verify` is pure FIPS 205 `slh-verify` with an empty context string.
 * - `encodeVerifyInput` builds the precompile calldata and `decodeOutput`
 *   reads the precompile's 32-byte result word.
 *
 * Every function validates its inputs and throws `SlhDsaError` on malformed
 * input. A well-formed but invalid signature makes `verify` return `false`.
 *
 * @module xlayer-pqc/slh-dsa
 */

import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { randomBytes } from '@noble/post-quantum/utils.js';

/** Security parameter `n` of SLH-DSA-SHA2-128s, in bytes. */
const N = 16;

/** Length of the FIPS 205 key generation seed `sk_seed || sk_prf || pk_seed`. */
export const SEED_LEN = 3 * N;
/** Length of a serialized public key `pk_seed || pk_root`. */
export const PK_LEN = 2 * N;
/** Length of a serialized signing key `sk_seed || sk_prf || pk_seed || pk_root`. */
export const SK_LEN = 4 * N;
/** Length of the message accepted by the precompile (a 32-byte digest). */
export const MSG_LEN = 32;
/** Length of an SLH-DSA-SHA2-128s signature. */
export const SIG_LEN = 7856;
/** Length of the precompile input `pk || msg || sig`. */
export const INPUT_LEN = PK_LEN + MSG_LEN + SIG_LEN;
/** Length of the precompile output word. */
export const OUTPUT_LEN = 32;

/** Address of the XLayer SLH-DSA verifier precompile, as a `0x`-prefixed hex string. */
export const SLH_DSA_PRECOMPILE_ADDRESS_HEX = '0x786c617965720000000000000000000000000101';
/**
 * Flat gas cost charged by the precompile on every call. Calibrated against
 * `ecrecover` with a ~1.6x margin (see the Rust README); may still change on chain.
 */
export const SLH_DSA_PRECOMPILE_GAS = 30_000;

/** Error codes carried by `SlhDsaError#code`. */
export const ErrorCode = Object.freeze({
  /** An input had the wrong number of bytes. */
  INVALID_LENGTH: 'INVALID_LENGTH',
  /** An input was not a `Uint8Array` (or, where accepted, a hex string). */
  INVALID_TYPE: 'INVALID_TYPE',
  /** A hex string contained non-hex characters or an odd number of digits. */
  INVALID_HEX: 'INVALID_HEX',
  /** A signing key whose embedded public key does not match its seeds. */
  INCONSISTENT_SIGNING_KEY: 'INCONSISTENT_SIGNING_KEY',
  /** A precompile output word that is neither `0x..00` nor `0x..01`. */
  INVALID_OUTPUT: 'INVALID_OUTPUT',
});

/**
 * Errors thrown by this SDK. Mirrors the Rust crate's `Error` enum; the
 * variant is in `code`, and `INVALID_LENGTH` errors also carry `what`,
 * `expected` and `actual`.
 */
export class SlhDsaError extends Error {
  /**
   * @param {string} code one of `ErrorCode`
   * @param {string} message human readable description
   * @param {{ what?: string, expected?: number, actual?: number }} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'SlhDsaError';
    this.code = code;
    if (details.what !== undefined) this.what = details.what;
    if (details.expected !== undefined) this.expected = details.expected;
    if (details.actual !== undefined) this.actual = details.actual;
  }
}

/**
 * Pure (non-prehash) FIPS 205 with an empty context string: noble builds
 * `M' = toByte(0, 1) || toByte(0, 1) || M`, as the Rust SDK and the precompile do.
 */
const PURE_EMPTY_CONTEXT = { context: new Uint8Array(0) };

/** Address of the XLayer SLH-DSA verifier precompile (20 bytes). Returns a fresh copy. */
export function precompileAddress() {
  return fromHex(SLH_DSA_PRECOMPILE_ADDRESS_HEX, 20, 'precompile address');
}

/**
 * Derives a keypair from the raw FIPS 205 key generation input
 * `sk_seed(16) || sk_prf(16) || pk_seed(16)` (`slh_keygen_internal`).
 *
 * Deterministic: the same seed always yields the same keypair. The seed is
 * secret; keep it as protected as the signing key itself.
 *
 * @param {Uint8Array} seed 48-byte seed
 * @returns {{ secretKey: Uint8Array, publicKey: Uint8Array }}
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function keygenFromSeed(seed) {
  checkBytes(seed, SEED_LEN, 'seed');
  const { secretKey, publicKey } = slh_dsa_sha2_128s.keygen(seed);
  return { secretKey, publicKey };
}

/**
 * Generates a fresh keypair from a seed drawn from the platform CSPRNG
 * (`crypto.getRandomValues`).
 *
 * @returns {{ secretKey: Uint8Array, publicKey: Uint8Array }}
 */
export function generate() {
  const seed = randomBytes(SEED_LEN);
  try {
    return keygenFromSeed(seed);
  } finally {
    seed.fill(0);
  }
}

/**
 * Returns the public key of a signing key, after checking that the embedded
 * public key matches the one derived from the seeds. The result is a copy that
 * does not share memory with `secretKey`.
 *
 * @param {Uint8Array} secretKey 64-byte signing key
 * @returns {Uint8Array} 32-byte public key
 * @throws {SlhDsaError} `INVALID_TYPE`, `INVALID_LENGTH` or `INCONSISTENT_SIGNING_KEY`
 */
export function getPublicKey(secretKey) {
  checkSigningKey(secretKey);
  return copyBytes(secretKey.subarray(SEED_LEN - N));
}

/**
 * Signs a 32-byte message with pure FIPS 205 `slh-sign`, an empty context
 * string and the hedged variant (`opt_rand` drawn from the platform CSPRNG),
 * the FIPS 205 default. Signatures differ between calls but all verify.
 * Matches the Rust SDK's `sign`.
 *
 * Note the argument order follows the Rust SDK (`sign(sk, msg)`), not noble's
 * `sign(msg, sk)`.
 *
 * @param {Uint8Array} secretKey 64-byte signing key
 * @param {Uint8Array} msg 32-byte message (usually a digest)
 * @returns {Uint8Array} 7856-byte signature
 * @throws {SlhDsaError} `INVALID_TYPE`, `INVALID_LENGTH` or `INCONSISTENT_SIGNING_KEY`
 */
export function sign(secretKey, msg) {
  checkSigningKey(secretKey);
  checkBytes(msg, MSG_LEN, 'message');
  const addrnd = randomBytes(N);
  try {
    return slh_dsa_sha2_128s.sign(msg, secretKey, { ...PURE_EMPTY_CONTEXT, extraEntropy: addrnd });
  } finally {
    addrnd.fill(0);
  }
}

/**
 * Signs a 32-byte message with pure FIPS 205 `slh-sign`, an empty context
 * string and the deterministic variant (`opt_rand = pk_seed`). The same key
 * and message always give the same signature, byte-for-byte identical to the
 * Rust SDK's `sign_deterministic`; prefer `sign` in production.
 *
 * @param {Uint8Array} secretKey 64-byte signing key
 * @param {Uint8Array} msg 32-byte message (usually a digest)
 * @returns {Uint8Array} 7856-byte signature
 * @throws {SlhDsaError} `INVALID_TYPE`, `INVALID_LENGTH` or `INCONSISTENT_SIGNING_KEY`
 */
export function signDeterministic(secretKey, msg) {
  checkSigningKey(secretKey);
  checkBytes(msg, MSG_LEN, 'message');
  return slh_dsa_sha2_128s.sign(msg, secretKey, { ...PURE_EMPTY_CONTEXT, extraEntropy: false });
}

/**
 * Verifies a signature with pure FIPS 205 `slh-verify` and an empty context
 * string, matching the XLayer precompile.
 *
 * @param {Uint8Array} publicKey 32-byte public key
 * @param {Uint8Array} msg 32-byte message
 * @param {Uint8Array} sig 7856-byte signature
 * @returns {boolean} `true` if the signature is valid
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH` for malformed inputs
 */
export function verify(publicKey, msg, sig) {
  checkBytes(publicKey, PK_LEN, 'public key');
  checkBytes(msg, MSG_LEN, 'message');
  checkBytes(sig, SIG_LEN, 'signature');
  return slh_dsa_sha2_128s.verify(sig, msg, publicKey, PURE_EMPTY_CONTEXT);
}

/**
 * Builds the precompile calldata `pk(32) || msg(32) || sig(7856)`
 * (`INPUT_LEN` bytes).
 *
 * @param {Uint8Array} publicKey 32-byte public key
 * @param {Uint8Array} msg 32-byte message
 * @param {Uint8Array} sig 7856-byte signature
 * @returns {Uint8Array} 7920-byte calldata
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function encodeVerifyInput(publicKey, msg, sig) {
  checkBytes(publicKey, PK_LEN, 'public key');
  checkBytes(msg, MSG_LEN, 'message');
  checkBytes(sig, SIG_LEN, 'signature');
  const input = new Uint8Array(INPUT_LEN);
  input.set(publicKey, 0);
  input.set(msg, PK_LEN);
  input.set(sig, PK_LEN + MSG_LEN);
  return input;
}

/**
 * Splits precompile calldata back into its parts. The parts are copies, also
 * for a Node.js `Buffer` input, so later changes to `input` do not affect them.
 *
 * @param {Uint8Array} input 7920-byte calldata
 * @returns {{ publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array }}
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function decodeVerifyInput(input) {
  checkBytes(input, INPUT_LEN, 'precompile input');
  return {
    publicKey: copyBytes(input.subarray(0, PK_LEN)),
    message: copyBytes(input.subarray(PK_LEN, PK_LEN + MSG_LEN)),
    signature: copyBytes(input.subarray(PK_LEN + MSG_LEN)),
  };
}

/**
 * Verifies precompile calldata locally, mirroring the on-chain check.
 *
 * @param {Uint8Array} input 7920-byte calldata
 * @returns {boolean}
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function verifyInput(input) {
  const { publicKey, message, signature } = decodeVerifyInput(input);
  return verify(publicKey, message, signature);
}

/**
 * Encodes a verification result as the precompile's 32-byte output word.
 *
 * @param {boolean} valid
 * @returns {Uint8Array} 32-byte word, `0x..01` or `0x..00`
 */
export function encodeOutput(valid) {
  if (typeof valid !== 'boolean') {
    throw new SlhDsaError(ErrorCode.INVALID_TYPE, 'valid must be a boolean');
  }
  const word = new Uint8Array(OUTPUT_LEN);
  word[OUTPUT_LEN - 1] = valid ? 1 : 0;
  return word;
}

/**
 * Decodes the precompile's 32-byte output word: `0x..01` is `true`, `0x..00`
 * is `false`. Accepts raw bytes or the hex `result` string of an `eth_call`.
 *
 * @param {Uint8Array | string} output 32-byte word or its hex encoding
 * @returns {boolean}
 * @throws {SlhDsaError} `INVALID_LENGTH` if not exactly 32 bytes (e.g. the
 *   empty `0x` result of a failed call), `INVALID_HEX`, `INVALID_TYPE`, or
 *   `INVALID_OUTPUT` for any other 32-byte value
 */
export function decodeOutput(output) {
  const word = typeof output === 'string' ? fromHex(output, undefined, 'precompile output') : output;
  checkBytes(word, OUTPUT_LEN, 'precompile output');
  for (let i = 0; i < OUTPUT_LEN - 1; i++) {
    if (word[i] !== 0) throw invalidOutput();
  }
  if (word[OUTPUT_LEN - 1] === 1) return true;
  if (word[OUTPUT_LEN - 1] === 0) return false;
  throw invalidOutput();
}

/**
 * Builds the `eth_call` transaction object for the precompile.
 *
 * @param {Uint8Array} input 7920-byte calldata from `encodeVerifyInput`
 * @returns {{ to: string, data: string }}
 * @throws {SlhDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function ethCallRequest(input) {
  checkBytes(input, INPUT_LEN, 'precompile input');
  return { to: SLH_DSA_PRECOMPILE_ADDRESS_HEX, data: toHex(input) };
}

/**
 * Encodes bytes as `0x`-prefixed lowercase hex.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 * @throws {SlhDsaError} `INVALID_TYPE`
 */
export function toHex(bytes) {
  checkBytes(bytes, undefined, 'bytes');
  let out = '0x';
  for (const b of bytes) out += HEX_DIGITS[b];
  return out;
}

/**
 * Decodes hex (optionally `0x`/`0X`-prefixed) into bytes.
 *
 * @param {string} hex
 * @param {number} [expectedLen] if set, the decoded length must match
 * @param {string} [what] name used in error messages
 * @returns {Uint8Array}
 * @throws {SlhDsaError} `INVALID_TYPE`, `INVALID_HEX` or `INVALID_LENGTH`
 */
export function fromHex(hex, expectedLen, what = 'hex input') {
  if (typeof hex !== 'string') {
    throw new SlhDsaError(ErrorCode.INVALID_TYPE, `${what} must be a hex string`);
  }
  const s = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new SlhDsaError(ErrorCode.INVALID_HEX, 'invalid hex encoding');
  }
  if (expectedLen !== undefined && s.length / 2 !== expectedLen) {
    throw invalidLength(what, expectedLen, s.length / 2);
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}

const HEX_DIGITS = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

function invalidLength(what, expected, actual) {
  return new SlhDsaError(
    ErrorCode.INVALID_LENGTH,
    `invalid ${what} length: expected ${expected} bytes, got ${actual}`,
    { what, expected, actual },
  );
}

function invalidOutput() {
  return new SlhDsaError(ErrorCode.INVALID_OUTPUT, 'invalid precompile output word');
}

/**
 * @param {unknown} value
 * @param {number | undefined} len required length, or `undefined` for any
 * @param {string} what
 */
function checkBytes(value, len, what) {
  if (!(value instanceof Uint8Array)) {
    throw new SlhDsaError(ErrorCode.INVALID_TYPE, `${what} must be a Uint8Array`);
  }
  if (len !== undefined && value.length !== len) {
    throw invalidLength(what, len, value.length);
  }
}

/**
 * Validates a 64-byte signing key: the embedded `pk_root` must match the one
 * derived from `sk_seed || sk_prf || pk_seed` (same check as the Rust SDK's
 * `SigningKey::from_bytes`). noble signs with whatever `pk_root` it is given,
 * which would yield signatures that never verify.
 *
 * @param {unknown} secretKey
 */
function checkSigningKey(secretKey) {
  checkBytes(secretKey, SK_LEN, 'signing key');
  // Copy explicitly: for a Node.js `Buffer`, `slice` returns a view, and
  // zeroing it below would wipe the caller's signing key.
  const seed = copyBytes(secretKey.subarray(0, SEED_LEN));
  let derived;
  try {
    derived = slh_dsa_sha2_128s.keygen(seed);
  } finally {
    seed.fill(0);
  }
  const ok = equalBytes(derived.secretKey, secretKey);
  derived.secretKey.fill(0);
  if (!ok) {
    throw new SlhDsaError(
      ErrorCode.INCONSISTENT_SIGNING_KEY,
      'invalid signing key: embedded public key does not match its seeds',
    );
  }
}

/**
 * Returns a fresh `Uint8Array` copy. Unlike `Uint8Array#slice`, this also
 * copies for a Node.js `Buffer`, whose `slice` returns a shared view.
 * @param {Uint8Array} bytes
 * @returns {Uint8Array}
 */
function copyBytes(bytes) {
  return new Uint8Array(bytes);
}

/** Constant-time comparison of two equal-length byte arrays. */
function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
