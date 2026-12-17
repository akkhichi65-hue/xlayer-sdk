// Behavioural tests for the public SDK API; mirrors ../../rust/slh-dsa/tests/sdk.rs.
//
// All seeds in this file are TEST-ONLY fixtures, never use them for real keys.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { describe, test } from 'node:test';

import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

import {
  decodeOutput,
  decodeVerifyInput,
  encodeOutput,
  encodeVerifyInput,
  ErrorCode,
  ethCallRequest,
  fromHex,
  generate,
  getPublicKey,
  INPUT_LEN,
  keygenFromSeed,
  MSG_LEN,
  OUTPUT_LEN,
  PK_LEN,
  precompileAddress,
  SEED_LEN,
  SIG_LEN,
  sign,
  signDeterministic,
  SK_LEN,
  SLH_DSA_PRECOMPILE_ADDRESS_HEX,
  SLH_DSA_PRECOMPILE_GAS,
  SlhDsaError,
  toHex,
  verify,
  verifyInput,
} from '../slh-dsa/index.js';

/** TEST-ONLY seed: bytes 0x00..0x2f (same as the Rust tests). */
const testSeed = () => Uint8Array.from({ length: SEED_LEN }, (_, i) => i);
/** TEST-ONLY message: bytes 0xa0..0xbf (same as the Rust tests). */
const testMsg = () => Uint8Array.from({ length: MSG_LEN }, (_, i) => 0xa0 + i);

// SLH-DSA-SHA2-128s signing is slow, so share one deterministic signature.
const { secretKey: sk, publicKey: pk } = keygenFromSeed(testSeed());
const sig = signDeterministic(sk, testMsg());

const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');
const flip = (bytes, pos, mask = 0x01) => {
  const out = bytes.slice();
  out[pos] ^= mask;
  return out;
};

/** Asserts that `fn` throws an `SlhDsaError` with the given code (and length details). */
function assertSdkError(fn, code, details = {}) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof SlhDsaError, `expected SlhDsaError, got ${err}`);
    assert.equal(err.code, code);
    for (const [k, v] of Object.entries(details)) assert.equal(err[k], v, k);
    return true;
  });
}

const lenErr = (what, expected, actual) => ({ what, expected, actual });

test('constants match the Rust SDK and the precompile', () => {
  assert.equal(PK_LEN, 32);
  assert.equal(SK_LEN, 64);
  assert.equal(MSG_LEN, 32);
  assert.equal(SEED_LEN, 48);
  assert.equal(SIG_LEN, 7856);
  assert.equal(INPUT_LEN, 7920);
  assert.equal(OUTPUT_LEN, 32);
  assert.equal(SLH_DSA_PRECOMPILE_GAS, 30_000);
  assert.equal(toHex(precompileAddress()), SLH_DSA_PRECOMPILE_ADDRESS_HEX);
  assert.equal(new TextDecoder().decode(precompileAddress().subarray(0, 6)), 'xlayer');
  // Lengths agree with noble's parameter set.
  assert.deepEqual(
    { ...slh_dsa_sha2_128s.lengths },
    { publicKey: PK_LEN, secretKey: SK_LEN, signature: SIG_LEN, seed: SEED_LEN, signRand: 16 },
  );
});

describe('keygen', () => {
  test('is deterministic and uses the FIPS 205 key layout', () => {
    const again = keygenFromSeed(testSeed());
    assert.deepEqual(again.publicKey, pk);
    assert.deepEqual(again.secretKey, sk);
    assert.equal(pk.length, PK_LEN);
    assert.equal(sk.length, SK_LEN);
    // SK = sk_seed || sk_prf || pk_seed || pk_root, PK = pk_seed || pk_root.
    assert.deepEqual(sk.subarray(0, SEED_LEN), testSeed());
    assert.deepEqual(sk.subarray(SEED_LEN - 16), pk);
    assert.deepEqual(getPublicKey(sk), pk);

    const other = flip(testSeed(), 0);
    assert.notDeepEqual(keygenFromSeed(other).publicKey, pk);
  });

  test('matches NIST ACVP SLH-DSA-SHA2-128s keyGen vectors', () => {
    // PUBLIC TEST VECTORS (NOT SECRETS): ACVP-Server SLH-DSA-keyGen-FIPS205
    // internalProjection.json, vsId 53, group 1, tcId 1-3. Same source as
    // ../../rust/slh-dsa/tests/acvp_keygen.rs.
    const vectors = [
      ['1010A04FBDBBE331EF54E52B4E58BCB0', '0A7334AC5998AF386CD155D989D6246C', '50DB57E8F03F02B7C670E4611F07C8CF',
        '50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056'],
      ['B7B737F12B3126A62C1AB73D2CA01ADE', 'C2167A2459932E6FF8F10367F8467F46', '9F564C6AB55A5F663F8BC049666EFC89',
        '9F564C6AB55A5F663F8BC049666EFC896B21ACB2ABF1D74E993FC76E06DB1962'],
      ['B5115CE989668E700771AB7FE5B8F3E1', 'AC448A60890EBB7A2335FB38DB696E17', '8096548A91C3A0F686BA9ACFBC0D06A8',
        '8096548A91C3A0F686BA9ACFBC0D06A81F878F269B0687BE4FA53264A8556C85'],
    ];
    for (const [skSeed, skPrf, pkSeed, expectedPk] of vectors) {
      const { publicKey } = keygenFromSeed(fromHex(skSeed + skPrf + pkSeed));
      assert.equal(toHex(publicKey), `0x${expectedPk.toLowerCase()}`);
    }
  });

  test('rejects a wrong seed length or type', () => {
    for (const len of [0, 16, SEED_LEN - 1, SEED_LEN + 1, 64]) {
      assertSdkError(() => keygenFromSeed(new Uint8Array(len)), ErrorCode.INVALID_LENGTH,
        lenErr('seed', SEED_LEN, len));
    }
    assertSdkError(() => keygenFromSeed(Array.from(testSeed())), ErrorCode.INVALID_TYPE);
    assertSdkError(() => keygenFromSeed(toHex(testSeed())), ErrorCode.INVALID_TYPE);
  });

  test('generate uses fresh randomness', () => {
    const a = generate();
    const b = generate();
    assert.notDeepEqual(a.publicKey, b.publicKey);
    assert.deepEqual(getPublicKey(a.secretKey), a.publicKey);
  });
});

describe('sign / verify', () => {
  test('round trip', () => {
    assert.equal(sig.length, SIG_LEN);
    assert.equal(verify(pk, testMsg(), sig), true);
  });

  test('deterministic signing is reproducible', () => {
    assert.deepEqual(signDeterministic(sk, testMsg()), sig);
    assert.deepEqual(signDeterministic(keygenFromSeed(testSeed()).secretKey, testMsg()), sig);
  });

  test('matches the Rust SDK regression digest', () => {
    // SHA-256 of the deterministic signature for the TEST-ONLY seed and message,
    // pinned in ../../rust/slh-dsa/tests/sdk.rs `deterministic_signature_regression`.
    assert.equal(sha256Hex(sig), 'a4b640c33b2d10b8eb8a2b78761fc0706b79d4a0cc01419e98c64e0a18cefd44');
  });

  test('matches noble pure slh-sign with an empty context', () => {
    // Default noble options are pure mode with an empty context.
    assert.deepEqual(slh_dsa_sha2_128s.sign(testMsg(), sk, { extraEntropy: false }), sig);
    assert.equal(slh_dsa_sha2_128s.verify(sig, testMsg(), pk), true);
    // A non-empty context is a different message: the precompile would reject it.
    const withCtx = slh_dsa_sha2_128s.sign(testMsg(), sk, { extraEntropy: false, context: Uint8Array.of(1) });
    assert.equal(verify(pk, testMsg(), withCtx), false);
  });

  test('default signing is hedged: randomized, and every signature verifies', () => {
    const s1 = sign(sk, testMsg());
    const s2 = sign(sk, testMsg());
    assert.notDeepEqual(s1, s2);
    assert.notDeepEqual(s1, sig);
    assert.equal(verify(pk, testMsg(), s1), true);
    assert.equal(verify(pk, testMsg(), s2), true);
  });

  test('tampered message fails', () => {
    for (const [byte, bit] of [[0, 0], [15, 3], [31, 7]]) {
      assert.equal(verify(pk, flip(testMsg(), byte, 1 << bit), sig), false, `flip ${byte}:${bit}`);
    }
  });

  test('tampered signature fails', () => {
    // Randomizer R, FORS signature, hypertree signature (first and last byte).
    for (const pos of [0, 15, 16, 2000, 3000, SIG_LEN - 1]) {
      assert.equal(verify(pk, testMsg(), flip(sig, pos)), false, `flip at ${pos}`);
    }
  });

  test('tampered or foreign public key fails', () => {
    for (const pos of [0, 15, 16, PK_LEN - 1]) {
      assert.equal(verify(flip(pk, pos, 0x80), testMsg(), sig), false, `flip at ${pos}`);
    }
    const other = keygenFromSeed(new Uint8Array(SEED_LEN).fill(0x55));
    assert.equal(verify(other.publicKey, testMsg(), sig), false);
  });

  test('wrong lengths and types are typed errors', () => {
    assertSdkError(() => verify(pk.subarray(0, 31), testMsg(), sig), ErrorCode.INVALID_LENGTH,
      lenErr('public key', PK_LEN, 31));
    assertSdkError(() => verify(pk, testMsg().subarray(0, 31), sig), ErrorCode.INVALID_LENGTH,
      lenErr('message', MSG_LEN, 31));
    assertSdkError(() => verify(pk, new Uint8Array(33), sig), ErrorCode.INVALID_LENGTH,
      lenErr('message', MSG_LEN, 33));
    assertSdkError(() => verify(pk, testMsg(), sig.subarray(0, SIG_LEN - 1)), ErrorCode.INVALID_LENGTH,
      lenErr('signature', SIG_LEN, SIG_LEN - 1));
    assertSdkError(() => sign(sk, new Uint8Array(31)), ErrorCode.INVALID_LENGTH, lenErr('message', MSG_LEN, 31));
    assertSdkError(() => sign(sk.subarray(0, 63), testMsg()), ErrorCode.INVALID_LENGTH,
      lenErr('signing key', SK_LEN, 63));
    assertSdkError(() => signDeterministic(sk, new Uint8Array(0)), ErrorCode.INVALID_LENGTH, lenErr('message', MSG_LEN, 0));
    assertSdkError(() => verify(toHex(pk), testMsg(), sig), ErrorCode.INVALID_TYPE);
    assertSdkError(() => sign(sk, null), ErrorCode.INVALID_TYPE);
  });

  test('inconsistent signing key is rejected before signing', () => {
    const corrupted = flip(sk, SK_LEN - 1); // pk_root no longer matches the seeds
    assertSdkError(() => sign(corrupted, testMsg()), ErrorCode.INCONSISTENT_SIGNING_KEY);
    assertSdkError(() => signDeterministic(corrupted, testMsg()), ErrorCode.INCONSISTENT_SIGNING_KEY);
    assertSdkError(() => getPublicKey(corrupted), ErrorCode.INCONSISTENT_SIGNING_KEY);
  });

  test('does not mutate caller inputs', () => {
    const skCopy = sk.slice();
    const msg = testMsg();
    sign(skCopy, msg);
    signDeterministic(skCopy, msg);
    getPublicKey(skCopy);
    assert.deepEqual(skCopy, sk);
    assert.deepEqual(msg, testMsg());
  });
});

describe('hex', () => {
  test('round trips with and without prefix, any case', () => {
    const pkHex = toHex(pk);
    assert.ok(pkHex.startsWith('0x') && pkHex.length === 2 + 2 * PK_LEN);
    assert.deepEqual(fromHex(pkHex, PK_LEN), pk);
    assert.deepEqual(fromHex(pkHex.slice(2).toUpperCase(), PK_LEN), pk);
    assert.deepEqual(fromHex(`0X${pkHex.slice(2)}`), pk);
    assert.deepEqual(fromHex(toHex(sig), SIG_LEN), sig);
    assert.deepEqual(fromHex('0x'), new Uint8Array(0));
  });

  test('rejects malformed hex', () => {
    assertSdkError(() => fromHex('zz'.repeat(PK_LEN)), ErrorCode.INVALID_HEX);
    assertSdkError(() => fromHex('0x0'), ErrorCode.INVALID_HEX);
    assertSdkError(() => fromHex('0x 0'), ErrorCode.INVALID_HEX);
    assertSdkError(() => fromHex('0x00', SIG_LEN, 'signature'), ErrorCode.INVALID_LENGTH,
      lenErr('signature', SIG_LEN, 1));
    assertSdkError(() => fromHex(123), ErrorCode.INVALID_TYPE);
    assertSdkError(() => toHex('00'), ErrorCode.INVALID_TYPE);
  });
});

describe('precompile', () => {
  test('encodeVerifyInput layout and decode round trip', () => {
    const msg = testMsg();
    const input = encodeVerifyInput(pk, msg, sig);
    assert.equal(input.length, INPUT_LEN);
    assert.deepEqual(input.subarray(0, PK_LEN), pk);
    assert.deepEqual(input.subarray(PK_LEN, PK_LEN + MSG_LEN), msg);
    assert.deepEqual(input.subarray(PK_LEN + MSG_LEN), sig);

    assert.deepEqual(decodeVerifyInput(input), { publicKey: pk, message: msg, signature: sig });

    assert.equal(verifyInput(input), true);
    assert.equal(verifyInput(flip(input, PK_LEN)), false);
    assertSdkError(() => verifyInput(input.subarray(0, INPUT_LEN - 1)), ErrorCode.INVALID_LENGTH,
      lenErr('precompile input', INPUT_LEN, INPUT_LEN - 1));
  });

  test('ethCallRequest targets the precompile with hex calldata', () => {
    const input = encodeVerifyInput(pk, testMsg(), sig);
    const req = ethCallRequest(input);
    assert.equal(req.to, SLH_DSA_PRECOMPILE_ADDRESS_HEX);
    assert.equal(req.data, toHex(input));
    assertSdkError(() => ethCallRequest(new Uint8Array(10)), ErrorCode.INVALID_LENGTH);
  });

  test('output word encode / decode', () => {
    const valid = new Uint8Array(32);
    valid[31] = 1;
    assert.deepEqual(encodeOutput(true), valid);
    assert.deepEqual(encodeOutput(false), new Uint8Array(32));
    assert.equal(decodeOutput(valid), true);
    assert.equal(decodeOutput(new Uint8Array(32)), false);
    // eth_call `result` hex strings.
    assert.equal(decodeOutput(`0x${'00'.repeat(31)}01`), true);
    assert.equal(decodeOutput(`0x${'00'.repeat(32)}`), false);

    const two = new Uint8Array(32);
    two[31] = 2;
    assertSdkError(() => decodeOutput(two), ErrorCode.INVALID_OUTPUT);
    const high = valid.slice();
    high[0] = 1;
    assertSdkError(() => decodeOutput(high), ErrorCode.INVALID_OUTPUT);

    for (const len of [0, 1, 31, 33]) {
      assertSdkError(() => decodeOutput(new Uint8Array(len)), ErrorCode.INVALID_LENGTH,
        lenErr('precompile output', OUTPUT_LEN, len));
    }
    // A failed / reverted call returns "0x".
    assertSdkError(() => decodeOutput('0x'), ErrorCode.INVALID_LENGTH, lenErr('precompile output', OUTPUT_LEN, 0));
    assertSdkError(() => decodeOutput('0xzz'), ErrorCode.INVALID_HEX);
    assertSdkError(() => encodeOutput(1), ErrorCode.INVALID_TYPE);
  });
});

describe('Node.js Buffer and typed-array views', () => {
  test('signing with a Buffer key works and leaves the key unchanged', () => {
    const key = Buffer.from(sk);
    const msg = Buffer.from(testMsg());
    assert.ok(verify(pk, testMsg(), sign(key, msg)));
    assert.deepEqual(Uint8Array.from(signDeterministic(key, msg)), sig);
    assert.deepEqual(getPublicKey(key), pk);
    assert.ok(key.equals(Buffer.from(sk)));
    assert.ok(msg.equals(Buffer.from(testMsg())));
  });

  test('a rejected Buffer key is left unchanged', () => {
    const bad = Buffer.from(flip(sk, SK_LEN - 1));
    const before = Buffer.from(bad);
    assertSdkError(() => sign(bad, testMsg()), ErrorCode.INCONSISTENT_SIGNING_KEY);
    assertSdkError(() => signDeterministic(bad, testMsg()), ErrorCode.INCONSISTENT_SIGNING_KEY);
    assertSdkError(() => getPublicKey(bad), ErrorCode.INCONSISTENT_SIGNING_KEY);
    assert.ok(bad.equals(before));
  });

  test('a key that is a view into a larger buffer is left unchanged', () => {
    const backing = new Uint8Array(SK_LEN + 16).fill(0xee);
    backing.set(sk, 8);
    const snapshot = backing.slice();
    assert.deepEqual(getPublicKey(backing.subarray(8, 8 + SK_LEN)), pk);
    assert.deepEqual(backing, snapshot);
  });

  test('getPublicKey returns a copy, not a view of the signing key', () => {
    for (const key of [sk.slice(), Buffer.from(sk)]) {
      const publicKey = getPublicKey(key);
      key.fill(0);
      assert.deepEqual(publicKey, pk);
    }
  });

  test('decodeVerifyInput returns copies for Uint8Array and Buffer input', () => {
    const calldata = encodeVerifyInput(pk, testMsg(), sig);
    for (const input of [calldata.slice(), Buffer.from(calldata)]) {
      const parts = decodeVerifyInput(input);
      input.fill(0);
      assert.deepEqual(parts.publicKey, pk);
      assert.deepEqual(parts.message, testMsg());
      assert.deepEqual(parts.signature, sig);
    }
  });
});
