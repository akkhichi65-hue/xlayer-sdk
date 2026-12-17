package slhdsa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return raw
}

func seedOf(b byte) []byte { return bytes.Repeat([]byte{b}, SeedLen) }

func mustKey(t *testing.T, seed []byte) *SigningKey {
	t.Helper()
	key, err := KeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func digest(b byte) []byte { return bytes.Repeat([]byte{b}, MsgLen) }

func TestConstantsMatchPrecompileSpec(t *testing.T) {
	if SeedLen != 48 || PKLen != 32 || SKLen != 64 || MsgLen != 32 || SigLen != 7856 || InputLen != 7920 || OutputLen != 32 {
		t.Fatalf("unexpected sizes: seed=%d pk=%d sk=%d msg=%d sig=%d input=%d out=%d", SeedLen, PKLen, SKLen, MsgLen, SigLen, InputLen, OutputLen)
	}
	if PrecompileGas != 30000 {
		t.Fatalf("PrecompileGas = %d", PrecompileGas)
	}
	if got := "0x" + hex.EncodeToString(PrecompileAddress[:]); got != PrecompileAddressHex {
		t.Fatalf("PrecompileAddress = %s, want %s", got, PrecompileAddressHex)
	}
}

func TestSignThenVerifyAcceptsAndTamperingIsRejected(t *testing.T) {
	key := mustKey(t, seedOf(1))
	msg := digest(0x42)
	for name, sign := range map[string]func([]byte) ([]byte, error){"hedged": key.Sign, "deterministic": key.SignDeterministic} {
		sig, err := sign(msg)
		if err != nil || len(sig) != SigLen {
			t.Fatalf("%s: len=%d err=%v", name, len(sig), err)
		}
		if ok, err := Verify(key.PublicKey(), msg, sig); err != nil || !ok {
			t.Fatalf("%s: valid signature rejected (%v)", name, err)
		}
		badMsg := bytes.Clone(msg)
		badMsg[0] ^= 1
		badSig := bytes.Clone(sig)
		badSig[len(badSig)/2] ^= 1
		badPK := key.PublicKey()
		badPK[0] ^= 1
		other := mustKey(t, seedOf(2))
		for what, c := range map[string]struct{ pk, msg, sig []byte }{
			"message":    {key.PublicKey(), badMsg, sig},
			"signature":  {key.PublicKey(), msg, badSig},
			"public key": {badPK, msg, sig},
			"other key":  {other.PublicKey(), msg, sig},
		} {
			if ok, err := Verify(c.pk, c.msg, c.sig); err != nil || ok {
				t.Errorf("%s: tampered %s accepted (ok=%v err=%v)", name, what, ok, err)
			}
		}
	}
}

func TestHedgedSignaturesDifferAndDeterministicRepeats(t *testing.T) {
	key := mustKey(t, seedOf(3))
	msg := digest(7)
	a, _ := key.SignDeterministic(msg)
	b, _ := key.SignDeterministic(msg)
	if !bytes.Equal(a, b) {
		t.Fatal("deterministic signing is not repeatable")
	}
	h1, _ := key.Sign(msg)
	h2, _ := key.Sign(msg)
	if bytes.Equal(h1, h2) || bytes.Equal(h1, a) {
		t.Fatal("hedged signing is not randomized")
	}
}

func TestSignRejectsMessagesThatAreNotADigest(t *testing.T) {
	key := mustKey(t, seedOf(4))
	for _, n := range []int{0, 31, 33} {
		if _, err := key.Sign(make([]byte, n)); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("Sign with %d bytes: %v", n, err)
		}
		if _, err := key.SignDeterministic(make([]byte, n)); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("SignDeterministic with %d bytes: %v", n, err)
		}
	}
}

func TestKeyFromSeedIsDeterministicAndRejectsBadLength(t *testing.T) {
	seed := seedOf(5)
	orig := bytes.Clone(seed)
	a, b := mustKey(t, seed), mustKey(t, seed)
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) || !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("same seed produced different keys")
	}
	if !bytes.Equal(seed, orig) {
		t.Fatal("KeyFromSeed modified the caller's seed")
	}
	if bytes.Equal(a.PublicKey(), mustKey(t, seedOf(6)).PublicKey()) {
		t.Fatal("different seeds produced the same key")
	}
	for _, n := range []int{0, 47, 49, 96} {
		if _, err := KeyFromSeed(make([]byte, n)); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("seed of %d bytes: err = %v", n, err)
		}
	}
}

func TestGenerateReturnsDistinctUsableKeys(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("two generated keys are equal")
	}
	sig, _ := a.Sign(digest(1))
	if ok, _ := Verify(a.PublicKey(), digest(1), sig); !ok {
		t.Fatal("generated key does not verify its own signature")
	}
}

func TestSigningKeyFromBytesRoundTripsAndRejectsInconsistentKeys(t *testing.T) {
	key := mustKey(t, seedOf(7))
	sk := key.Bytes()
	if len(sk) != SKLen {
		t.Fatalf("signing key is %d bytes", len(sk))
	}
	parsed, err := SigningKeyFromBytes(sk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Bytes(), sk) || !bytes.Equal(parsed.PublicKey(), key.PublicKey()) {
		t.Fatal("round trip changed the key")
	}
	bad := bytes.Clone(sk)
	bad[SKLen-1] ^= 1 // pk_root no longer matches the seeds
	if _, err := SigningKeyFromBytes(bad); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("corrupted public part: err = %v", err)
	}
	if _, err := SigningKeyFromBytes(sk[:SKLen-1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short key: err = %v", err)
	}
}

func TestStringShowsOnlyThePublicKey(t *testing.T) {
	key := mustKey(t, seedOf(9))
	s := key.String()
	if !strings.Contains(s, hex.EncodeToString(key.PublicKey())) {
		t.Fatalf("String() does not show the public key: %s", s)
	}
	if strings.Contains(s, hex.EncodeToString(key.Bytes()[:32])) {
		t.Fatalf("String() leaks the signing key: %s", s)
	}
}

func TestVerifyRejectsWrongLengthsWithTypedErrors(t *testing.T) {
	key := mustKey(t, seedOf(10))
	sig, _ := key.Sign(digest(1))
	for name, c := range map[string]struct{ pk, msg, sig []byte }{
		"short pk":  {key.PublicKey()[:PKLen-1], digest(1), sig},
		"short msg": {key.PublicKey(), digest(1)[:MsgLen-1], sig},
		"short sig": {key.PublicKey(), digest(1), sig[:SigLen-1]},
	} {
		if _, err := Verify(c.pk, c.msg, c.sig); !errors.Is(err, ErrInvalidLength) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEncodeVerifyInputLayoutAndDecodeRoundTrip(t *testing.T) {
	key := mustKey(t, seedOf(11))
	msg := digest(0x42)
	sig, _ := key.SignDeterministic(msg)
	input, err := EncodeVerifyInput(key.PublicKey(), msg, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(input) != InputLen {
		t.Fatalf("calldata is %d bytes", len(input))
	}
	if !bytes.Equal(input[:PKLen], key.PublicKey()) || !bytes.Equal(input[PKLen:PKLen+MsgLen], msg) || !bytes.Equal(input[PKLen+MsgLen:], sig) {
		t.Fatal("calldata is not pk || msg || sig")
	}
	pk, m, s, err := DecodeVerifyInput(input)
	if err != nil || !bytes.Equal(pk, key.PublicKey()) || !bytes.Equal(m, msg) || !bytes.Equal(s, sig) {
		t.Fatalf("decode did not invert encode (%v)", err)
	}
	if ok, err := VerifyInput(input); err != nil || !ok {
		t.Fatalf("VerifyInput = %v, %v", ok, err)
	}
	input[PKLen] ^= 1
	if ok, err := VerifyInput(input); err != nil || ok {
		t.Fatalf("VerifyInput accepted a tampered message (%v, %v)", ok, err)
	}
	if _, _, _, err := DecodeVerifyInput(input[:InputLen-1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short input: %v", err)
	}
	if _, _, _, err := DecodeVerifyInput(append(input, 0)); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("long input: %v", err)
	}
	if _, err := EncodeVerifyInput(key.PublicKey()[:1], msg, sig); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short pk: %v", err)
	}
	if _, err := EncodeVerifyInput(key.PublicKey(), msg[:1], sig); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short msg: %v", err)
	}
	if _, err := EncodeVerifyInput(key.PublicKey(), msg, sig[:1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short sig: %v", err)
	}
}

func TestDecodeOutput(t *testing.T) {
	word := func(last byte, first byte) []byte {
		w := make([]byte, OutputLen)
		w[0], w[OutputLen-1] = first, last
		return w
	}
	for name, c := range map[string]struct {
		in   []byte
		want bool
		err  error
	}{
		"true":            {word(1, 0), true, nil},
		"false":           {word(0, 0), false, nil},
		"two":             {word(2, 0), false, ErrInvalidOutput},
		"high byte set":   {word(1, 1), false, ErrInvalidOutput},
		"empty output":    {nil, false, ErrInvalidLength},
		"short output":    {make([]byte, 31), false, ErrInvalidLength},
		"too long output": {make([]byte, 33), false, ErrInvalidLength},
	} {
		got, err := DecodeOutput(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", name, got, err, c.want, c.err)
		}
	}
}

func TestNISTACVPKeyGenVectors(t *testing.T) {
	if len(acvpKeyGenVectors) != 10 {
		t.Fatalf("have %d keygen vectors, want 10", len(acvpKeyGenVectors))
	}
	for _, v := range acvpKeyGenVectors {
		seed := append(append(unhex(t, v.skSeed), unhex(t, v.skPrf)...), unhex(t, v.pkSeed)...)
		key := mustKey(t, seed)
		if !bytes.Equal(key.PublicKey(), unhex(t, v.pk)) {
			t.Errorf("tcId %d: public key differs", v.tcID)
		}
		// sk = sk_seed || sk_prf || pk_seed || pk_root
		if want := append(bytes.Clone(seed), unhex(t, v.pk)[16:]...); !bytes.Equal(key.Bytes(), want) {
			t.Errorf("tcId %d: signing key differs", v.tcID)
		}
	}
}

// The fixture is produced by the XLayer SLH-DSA precompile's own verifier (slh-dsa 0.2.0-rc.5):
// SLH-DSA-SHA2-128s, empty context, 32-byte digest. Vector i derives its key from the single
// byte b=i via sk_seed=[b;16], sk_prf=[b^0x55;16], pk_seed=[b^0xaa;16].
func TestChainVerifierVectorsInteroperate(t *testing.T) {
	data, err := os.ReadFile("testdata/xlayer-precompile-sha2-128s.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Vectors []struct{ Pk, Digest, Sig string }
	}
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Vectors) == 0 {
		t.Fatal("empty fixture")
	}
	for i, v := range fixture.Vectors {
		b := byte(i)
		seed := bytes.Join([][]byte{bytes.Repeat([]byte{b}, 16), bytes.Repeat([]byte{b ^ 0x55}, 16), bytes.Repeat([]byte{b ^ 0xaa}, 16)}, nil)
		if !bytes.Equal(mustKey(t, seed).PublicKey(), unhex(t, v.Pk)) {
			t.Errorf("vector %d: seeded public key differs from the Rust implementation", i)
		}
		if ok, err := Verify(unhex(t, v.Pk), unhex(t, v.Digest), unhex(t, v.Sig)); err != nil || !ok {
			t.Errorf("vector %d: Rust signature rejected (%v)", i, err)
		}
	}
}
