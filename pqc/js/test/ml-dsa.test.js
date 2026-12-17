// Tests for xlayer-pqc/ml-dsa; mirrors ../../rust/ml-dsa/tests/{sdk,kat}.rs.
//
// All seeds in this file are TEST-ONLY fixtures, never use them for real keys.
//
// The known-answer vectors are PUBLIC TEST VECTORS — NOT SECRETS, shared with
// the Rust SDK: ../../rust/ml-dsa/tests/vectors/ (NIST ACVP-Server ML-DSA
// FIPS204 keyGen / sigGen / sigVer ML-DSA-65 subsets and C2SP Wycheproof
// mldsa_65_verify_test; each file records its source URL and the SHA-256 of
// the original download). The SDK only exposes pure ML-DSA with an empty
// context (what the precompile verifies): empty-context vectors must give the
// expected result through the SDK, and every signature made with a non-empty
// context must be rejected by it.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, test } from 'node:test';

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

import * as sdk from '../ml-dsa/index.js';
import {
  BASE_GAS,
  decodeOutput,
  decodeVerifyInput,
  encodeOutput,
  encodeVerifyInput,
  ErrorCode,
  estimateGas,
  ethCallRequest,
  fromHex,
  GAS_PER_WORD,
  generate,
  getPublicKey,
  keygenFromSeed,
  MIN_INPUT_LEN,
  ML_DSA_PRECOMPILE_ADDRESS_HEX,
  MlDsaError,
  OUTPUT_LEN,
  PK_LEN,
  precompileAddress,
  SEED_LEN,
  SIG_LEN,
  sign,
  signDeterministic,
  SK_LEN,
  toHex,
  verify,
  verifyInput,
} from '../ml-dsa/index.js';

/** TEST-ONLY seed: bytes 0x00..0x1f. */
const testSeed = () => Uint8Array.from({ length: SEED_LEN }, (_, i) => i);
/** TEST-ONLY message: bytes 0xa0..0xbf (a 32-byte "digest"). */
const testMsg = () => Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const { secretKey: SK, publicKey: PK } = keygenFromSeed(testSeed());
const SIG = signDeterministic(SK, testMsg());

function mlDsaError(code, extra = {}) {
  return (err) => {
    assert.ok(err instanceof MlDsaError, String(err));
    assert.equal(err.name, 'MlDsaError');
    assert.equal(err.code, code);
    for (const [k, v] of Object.entries(extra)) assert.equal(err[k], v, k);
    return true;
  };
}

describe('SDK behaviour', () => {
  test('constants', () => {
    assert.deepEqual(
      [PK_LEN, SK_LEN, SIG_LEN, SEED_LEN, MIN_INPUT_LEN, OUTPUT_LEN, BASE_GAS, GAS_PER_WORD],
      [1952, 4032, 3309, 32, 5261, 32, 9000, 6],
    );
    assert.deepEqual(ml_dsa65.lengths, {
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: SEED_LEN,
      signature: SIG_LEN,
      signRand: 32,
    });
    assert.equal(ML_DSA_PRECOMPILE_ADDRESS_HEX, '0x786c617965720000000000000000000000000100');
    const addr = precompileAddress();
    assert.equal(addr.length, 20);
    assert.equal(new TextDecoder().decode(addr.subarray(0, 6)), 'xlayer');
    addr[0] = 0;
    assert.equal(precompileAddress()[0], 0x78, 'fresh copy');
  });

  test('matches the Rust SDK byte for byte', () => {
    // SHA-256 of the Rust SDK's outputs (xlayer-ml-dsa, libcrux-ml-dsa =0.0.12)
    // for the TEST-ONLY seed: keygen_from_seed, then sign_deterministic over
    // 0xa0..0xbf and over (i * 7) & 0xff for i in 0..100. Self-generated
    // regression values, not NIST vectors.
    assert.equal(sha256(PK), 'd666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9');
    assert.equal(sha256(SIG), 'bde8672aa41859419623f97f3e7fef718d6a36ce6c76d625a9b2ebc69b18a187');
    const m100 = Uint8Array.from({ length: 100 }, (_, i) => (i * 7) & 0xff);
    assert.equal(
      sha256(signDeterministic(SK, m100)),
      '0c06701e8c804ccca7797f41c2eb462da4de43cd6163c78a6c1fbaf6be85c193',
    );
  });

  test('keygen is deterministic', () => {
    const a = keygenFromSeed(testSeed());
    assert.deepEqual(a.publicKey, PK);
    assert.deepEqual(a.secretKey, SK);
    assert.equal(PK.length, PK_LEN);
    assert.equal(SK.length, SK_LEN);
    // FIPS 204: PK and SK both start with rho.
    assert.deepEqual(SK.subarray(0, 32), PK.subarray(0, 32));
    assert.deepEqual(getPublicKey(SK), PK);
    const other = testSeed();
    other[0] ^= 1;
    assert.notDeepEqual(keygenFromSeed(other).publicKey, PK);
  });

  test('keygen rejects a wrong seed length', () => {
    for (const len of [0, 1, 31, 33, 48]) {
      assert.throws(
        () => keygenFromSeed(new Uint8Array(len)),
        mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'seed', expected: 32, actual: len }),
      );
    }
  });

  test('generate uses fresh randomness', () => {
    const a = generate();
    const b = generate();
    assert.notDeepEqual(a.publicKey, b.publicKey);
    assert.deepEqual(getPublicKey(a.secretKey), a.publicKey);
  });

  test('sign / verify round trip for any message length', () => {
    assert.equal(SIG.length, SIG_LEN);
    assert.ok(verify(PK, testMsg(), SIG));
    for (const len of [0, 1, 31, 32, 33, 1000, 4096]) {
      const msg = Uint8Array.from({ length: len }, (_, i) => (i * 7) & 0xff);
      const hedged = sign(SK, msg);
      const det = signDeterministic(SK, msg);
      assert.ok(verify(PK, msg, hedged), `hedged ${len}`);
      assert.ok(verify(PK, msg, det), `deterministic ${len}`);
      const longer = new Uint8Array(len + 1);
      longer.set(msg);
      assert.equal(verify(PK, longer, det), false, `appended ${len}`);
    }
  });

  test('deterministic signing is reproducible', () => {
    assert.deepEqual(signDeterministic(SK, testMsg()), SIG);
    assert.deepEqual(signDeterministic(keygenFromSeed(testSeed()).secretKey, testMsg()), SIG);
  });

  test('hedged signatures differ and all verify', () => {
    const s1 = sign(SK, testMsg());
    const s2 = sign(SK, testMsg());
    assert.notDeepEqual(s1, s2);
    assert.notDeepEqual(s1, SIG);
    assert.ok(verify(PK, testMsg(), s1));
    assert.ok(verify(PK, testMsg(), s2));
  });

  test('pure ML-DSA with an empty context, like the precompile', () => {
    const ctx = { context: new Uint8Array(0) };
    assert.deepEqual(ml_dsa65.sign(testMsg(), SK, { ...ctx, extraEntropy: false }), SIG);
    assert.ok(ml_dsa65.verify(SIG, testMsg(), PK, ctx));
    // A signature made with any other context must not verify.
    const withCtx = ml_dsa65.sign(testMsg(), SK, { context: new TextEncoder().encode('xlayer') });
    assert.equal(verify(PK, testMsg(), withCtx), false);
  });

  test('tampering fails', () => {
    for (const [i, bit] of [[0, 0], [15, 3], [31, 7]]) {
      const msg = testMsg();
      msg[i] ^= 1 << bit;
      assert.equal(verify(PK, msg, SIG), false);
    }
    // Commitment hash c~, response z and hint h.
    for (const pos of [0, 47, 48, 1000, 3000, SIG_LEN - 62, SIG_LEN - 1]) {
      const sig = SIG.slice();
      sig[pos] ^= 1;
      assert.equal(verify(PK, testMsg(), sig), false, `sig flip ${pos}`);
    }
    for (const pos of [0, 31, 32, 1000, PK_LEN - 1]) {
      const pk = PK.slice();
      pk[pos] ^= 0x80;
      assert.equal(verify(pk, testMsg(), SIG), false, `pk flip ${pos}`);
    }
    const otherPk = keygenFromSeed(new Uint8Array(32).fill(0x55)).publicKey;
    assert.equal(verify(otherPk, testMsg(), SIG), false);
  });

  test('malformed signatures are invalid, not an exception', () => {
    const sig = SIG.slice();
    sig.fill(0xff, SIG_LEN - 61);
    assert.equal(verify(PK, testMsg(), sig), false);
    assert.equal(verify(PK, testMsg(), new Uint8Array(SIG_LEN)), false);
    assert.equal(verify(PK, testMsg(), new Uint8Array(SIG_LEN).fill(0xff)), false);
  });

  test('wrong lengths are typed errors', () => {
    assert.throws(
      () => verify(PK.subarray(1), testMsg(), SIG),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'public key', expected: PK_LEN, actual: PK_LEN - 1 }),
    );
    assert.throws(
      () => verify(PK, testMsg(), SIG.subarray(1)),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signature', expected: SIG_LEN, actual: SIG_LEN - 1 }),
    );
    assert.throws(
      () => encodeVerifyInput(PK, new Uint8Array(SIG_LEN + 1), testMsg()),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signature' }),
    );
    for (const f of [sign, signDeterministic]) {
      assert.throws(
        () => f(SK.subarray(1), testMsg()),
        mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signing key', expected: SK_LEN, actual: SK_LEN - 1 }),
      );
    }
    assert.throws(() => getPublicKey(new Uint8Array(0)), mlDsaError(ErrorCode.INVALID_LENGTH));
  });

  test('wrong types are INVALID_TYPE', () => {
    const invalidType = mlDsaError(ErrorCode.INVALID_TYPE);
    assert.throws(() => verify(Array.from(PK), testMsg(), SIG), invalidType);
    assert.throws(() => sign(SK, 'hello'), invalidType);
    assert.throws(() => signDeterministic('sk', testMsg()), invalidType);
    assert.throws(() => keygenFromSeed(undefined), invalidType);
    assert.throws(() => estimateGas(-1), invalidType);
    assert.throws(() => estimateGas(1.5), invalidType);
    assert.throws(() => estimateGas('32'), invalidType);
    assert.throws(() => encodeOutput(1), invalidType);
    assert.throws(() => decodeOutput(null), invalidType);
    assert.throws(() => toHex([1, 2]), invalidType);
    // Node Buffers are Uint8Arrays and are accepted.
    assert.ok(verify(Buffer.from(PK), Buffer.from(testMsg()), Buffer.from(SIG)));
  });

  test('signing keys are checked against their public key', () => {
    // rho (0..32) or tr (64..128) no longer matches the public key derived
    // from s1 / s2: the Rust SDK's SigningKey::from_bytes check.
    for (const pos of [0, 31, 64, 127]) {
      const bad = SK.slice();
      bad[pos] ^= 1;
      for (const f of [getPublicKey, (k) => sign(k, testMsg()), (k) => signDeterministic(k, testMsg())]) {
        assert.throws(() => f(bad), mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY), `flip ${pos}`);
      }
    }
    // s1 coefficients out of range.
    assert.throws(
      () => getPublicKey(new Uint8Array(SK_LEN).fill(0xff)),
      mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY),
    );
    // Another key's rho / K / tr spliced in.
    const other = keygenFromSeed(new Uint8Array(32).fill(0x55)).secretKey;
    const spliced = SK.slice();
    spliced.set(other.subarray(0, 128));
    assert.throws(() => getPublicKey(spliced), mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY));
  });

  test('hex helpers', () => {
    assert.equal(toHex(new Uint8Array([0x00, 0xab, 0xff])), '0x00abff');
    assert.deepEqual(fromHex('0xAAbb'), new Uint8Array([0xaa, 0xbb]));
    assert.deepEqual(fromHex('0Xab'), new Uint8Array([0xab]));
    assert.deepEqual(fromHex(''), new Uint8Array());
    assert.throws(() => fromHex('abc'), mlDsaError(ErrorCode.INVALID_HEX));
    assert.throws(() => fromHex('zz'), mlDsaError(ErrorCode.INVALID_HEX));
    assert.throws(() => fromHex(12), mlDsaError(ErrorCode.INVALID_TYPE));
    assert.throws(
      () => fromHex('0x0011', 3, 'thing'),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'thing', expected: 3, actual: 2 }),
    );
    assert.deepEqual(fromHex(toHex(SIG), SIG_LEN), SIG);
  });

  test('calldata layout pk || sig || msg', () => {
    const msg = testMsg();
    const input = encodeVerifyInput(PK, SIG, msg);
    assert.equal(input.length, 5261 + 32);
    assert.deepEqual(input.subarray(0, PK_LEN), PK);
    assert.deepEqual(input.subarray(PK_LEN, MIN_INPUT_LEN), SIG);
    assert.deepEqual(input.subarray(MIN_INPUT_LEN), msg);
    const decoded = decodeVerifyInput(input);
    assert.deepEqual(decoded, { publicKey: PK, signature: SIG, message: msg });
    decoded.publicKey[0] ^= 1;
    assert.equal(input[0], PK[0], 'decodeVerifyInput returns copies');
    assert.ok(verifyInput(input));
    for (const pos of [0, PK_LEN, MIN_INPUT_LEN, input.length - 1]) {
      const t = input.slice();
      t[pos] ^= 1;
      assert.equal(verifyInput(t), false, `flip ${pos}`);
    }
    for (const len of [0, 1, 33, 500]) {
      const m = new Uint8Array(len).fill(0x5a);
      const data = encodeVerifyInput(PK, sign(SK, m), m);
      assert.equal(data.length, 5261 + len);
      assert.ok(verifyInput(data), `len ${len}`);
    }
    for (const len of [0, PK_LEN, MIN_INPUT_LEN - 1]) {
      assert.throws(
        () => verifyInput(new Uint8Array(len)),
        mlDsaError(ErrorCode.INPUT_TOO_SHORT, { min: MIN_INPUT_LEN, actual: len }),
      );
    }
    // Exactly pk || sig is a well-formed call with an empty message.
    assert.equal(verifyInput(new Uint8Array(MIN_INPUT_LEN)), false);
  });

  test('gas formula', () => {
    const cases = [[0, 9000], [1, 9006], [31, 9006], [32, 9006], [33, 9012], [64, 9012], [65, 9018], [1024, 9192]];
    for (const [len, gas] of cases) assert.equal(estimateGas(len), gas, `len ${len}`);
    assert.equal(estimateGas(0xffffffff), 9000 + 6 * 2 ** 27);
  });

  test('output word', () => {
    const valid = new Uint8Array(32);
    valid[31] = 1;
    assert.deepEqual(encodeOutput(true), valid);
    assert.deepEqual(encodeOutput(false), new Uint8Array(32));
    assert.equal(decodeOutput(valid), true);
    assert.equal(decodeOutput(new Uint8Array(32)), false);
    assert.equal(decodeOutput(toHex(valid)), true);
    const two = new Uint8Array(32);
    two[31] = 2;
    assert.throws(() => decodeOutput(two), mlDsaError(ErrorCode.INVALID_OUTPUT));
    const high = valid.slice();
    high[0] = 1;
    assert.throws(() => decodeOutput(high), mlDsaError(ErrorCode.INVALID_OUTPUT));
    for (const len of [0, 31, 33]) {
      assert.throws(
        () => decodeOutput(new Uint8Array(len)),
        mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'precompile output', expected: 32, actual: len }),
      );
    }
    assert.throws(() => decodeOutput('0x'), mlDsaError(ErrorCode.INVALID_LENGTH));
    assert.throws(() => decodeOutput('0xzz'), mlDsaError(ErrorCode.INVALID_HEX));
  });

  test('eth_call request', () => {
    const data = encodeVerifyInput(PK, SIG, testMsg());
    assert.deepEqual(ethCallRequest(data), { to: ML_DSA_PRECOMPILE_ADDRESS_HEX, data: toHex(data) });
    assert.throws(
      () => ethCallRequest(data.subarray(0, MIN_INPUT_LEN - 1)),
      mlDsaError(ErrorCode.INPUT_TOO_SHORT, { min: MIN_INPUT_LEN }),
    );
  });

  test('public API surface', () => {
    assert.deepEqual(Object.keys(sdk).sort(), [
      'BASE_GAS', 'ErrorCode', 'GAS_PER_WORD', 'MIN_INPUT_LEN', 'ML_DSA_PRECOMPILE_ADDRESS_HEX',
      'MlDsaError', 'OUTPUT_LEN', 'PK_LEN', 'SEED_LEN', 'SIG_LEN', 'SK_LEN', 'decodeOutput',
      'decodeVerifyInput', 'encodeOutput', 'encodeVerifyInput', 'estimateGas', 'ethCallRequest',
      'fromHex', 'generate', 'getPublicKey', 'keygenFromSeed', 'precompileAddress', 'sign',
      'signDeterministic', 'toHex', 'verify', 'verifyInput',
    ]);
  });
});

const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../rust/ml-dsa/tests/vectors/${name}`, import.meta.url), 'utf8'));

describe('known-answer vectors', () => {
  test('ACVP keyGen (25 vectors)', () => {
    let n = 0;
    for (const g of load('acvp_mldsa65_keygen.json').testGroups) {
      assert.equal(g.parameterSet, 'ML-DSA-65');
      for (const t of g.tests) {
        const { secretKey, publicKey } = keygenFromSeed(fromHex(t.seed));
        assert.equal(toHex(publicKey), `0x${t.pk.toLowerCase()}`, `tcId ${t.tcId}`);
        assert.equal(toHex(secretKey), `0x${t.sk.toLowerCase()}`, `tcId ${t.tcId}`);
        assert.deepEqual(getPublicKey(secretKey), publicKey, `tcId ${t.tcId}`);
        n++;
      }
    }
    assert.equal(n, 25);
  });

  test('ACVP sigGen external/pure (30 vectors)', () => {
    let [n, det, emptyCtx] = [0, 0, 0];
    for (const g of load('acvp_mldsa65_siggen.json').testGroups) {
      for (const t of g.tests) {
        const sk = fromHex(t.sk);
        const pk = fromHex(t.pk);
        const msg = fromHex(t.message);
        const ctx = fromHex(t.context);
        const sig = fromHex(t.signature);
        // The backend reproduces every vector with its own context and rnd.
        const rnd = g.deterministic ? false : fromHex(t.rnd);
        assert.deepEqual(ml_dsa65.sign(msg, sk, { context: ctx, extraEntropy: rnd }), sig, `tcId ${t.tcId}`);
        if (ctx.length === 0) {
          assert.ok(verify(pk, msg, sig), `tcId ${t.tcId}`);
          assert.ok(verifyInput(encodeVerifyInput(pk, sig, msg)), `tcId ${t.tcId}`);
          emptyCtx++;
          if (g.deterministic) {
            assert.deepEqual(signDeterministic(sk, msg), sig, `tcId ${t.tcId}`);
            det++;
          }
        } else {
          assert.equal(verify(pk, msg, sig), false, `tcId ${t.tcId}: non-empty context`);
        }
        n++;
      }
    }
    assert.deepEqual([n, det, emptyCtx], [30, 1, 2]);
  });

  test('ACVP sigVer external/pure (15 vectors)', () => {
    let [n, emptyCtx] = [0, 0];
    for (const g of load('acvp_mldsa65_sigver.json').testGroups) {
      for (const t of g.tests) {
        const pk = fromHex(t.pk);
        const msg = fromHex(t.message);
        const ctx = fromHex(t.context);
        const sig = fromHex(t.signature);
        const backend = ml_dsa65.verify(sig, msg, pk, { context: ctx });
        assert.equal(backend, t.testPassed, `tcId ${t.tcId} (${t.reason})`);
        if (ctx.length === 0) {
          assert.equal(verify(pk, msg, sig), t.testPassed, `tcId ${t.tcId} (${t.reason})`);
          emptyCtx++;
        } else {
          assert.equal(verify(pk, msg, sig), false, `tcId ${t.tcId}: non-empty context`);
        }
        n++;
      }
    }
    assert.deepEqual([n, emptyCtx], [15, 1]);
  });

  test('Wycheproof mldsa_65_verify (210 vectors)', () => {
    const file = load('wycheproof_mldsa_65_verify_test.json');
    assert.equal(file.algorithm, 'ML-DSA-65');
    let [emptyCtx, withCtx, valid] = [0, 0, 0];
    for (const g of file.testGroups) {
      const pk = fromHex(g.publicKey);
      for (const t of g.tests) {
        const msg = fromHex(t.msg);
        const sig = fromHex(t.sig);
        let got;
        try {
          got = verify(pk, msg, sig);
        } catch (err) {
          // Wrong-length keys / signatures are typed errors, i.e. invalid.
          assert.ok(err instanceof MlDsaError && err.code === ErrorCode.INVALID_LENGTH, `tcId ${t.tcId}`);
          got = false;
        }
        if (t.ctx === undefined || t.ctx === '') {
          assert.equal(got, t.result === 'valid', `tcId ${t.tcId} (${t.comment})`);
          emptyCtx++;
          valid += Number(got);
        } else {
          assert.equal(got, false, `tcId ${t.tcId}: non-empty context`);
          withCtx++;
        }
      }
    }
    assert.deepEqual([emptyCtx, withCtx, valid], [203, 7, 77]);
  });
});

describe('Node.js Buffer input and signature self-verification', () => {
  test('signing with a Buffer key leaves the key unchanged', () => {
    const key = Buffer.from(SK);
    assert.deepEqual(Uint8Array.from(signDeterministic(key, testMsg())), SIG);
    assert.ok(verify(PK, testMsg(), sign(key, testMsg())));
    assert.deepEqual(Uint8Array.from(getPublicKey(key)), PK);
    assert.ok(key.equals(Buffer.from(SK)));
  });

  test('decodeVerifyInput returns copies for Uint8Array and Buffer input', () => {
    const calldata = encodeVerifyInput(PK, SIG, testMsg());
    for (const input of [calldata.slice(), Buffer.from(calldata)]) {
      const parts = decodeVerifyInput(input);
      input.fill(0);
      assert.deepEqual(parts.publicKey, PK);
      assert.deepEqual(parts.signature, SIG);
      assert.deepEqual(parts.message, testMsg());
    }
  });

  test('a signature that fails self-verification is an error, never returned', () => {
    // TEST-ONLY corruption of t0, which getPublicKey cannot detect. With this
    // key and message the deterministic signature would not verify.
    const corrupted = SK.slice();
    corrupted[1550] ^= 0x55;
    assert.deepEqual(getPublicKey(corrupted), PK);
    assert.throws(
      () => signDeterministic(corrupted, testMsg()),
      mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY),
    );
    for (let i = 0; i < 10; i++) {
      let hedged;
      try {
        hedged = sign(corrupted, testMsg());
      } catch (err) {
        assert.ok(mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY)(err));
        continue;
      }
      assert.ok(verify(PK, testMsg(), hedged));
    }
  });
});
