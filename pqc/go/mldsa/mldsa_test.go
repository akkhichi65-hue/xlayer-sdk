package mldsa

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// The NIST ACVP and Wycheproof vectors are shared with the Rust SDK, which owns them.
const vectorsDir = "../../rust/ml-dsa/tests/vectors"

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return raw
}

func loadVectors(t *testing.T, name string, into interface{}) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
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

func TestConstantsMatchPrecompileSpec(t *testing.T) {
	if SeedLen != 32 || PKLen != 1952 || SKLen != 4032 || SigLen != 3309 || MinInputLen != 5261 || OutputLen != 32 {
		t.Fatalf("unexpected sizes: seed=%d pk=%d sk=%d sig=%d min=%d out=%d", SeedLen, PKLen, SKLen, SigLen, MinInputLen, OutputLen)
	}
	if BaseGas != 9000 || GasPerWord != 6 {
		t.Fatalf("unexpected gas schedule: %d + %d/word", BaseGas, GasPerWord)
	}
	if got := "0x" + hex.EncodeToString(PrecompileAddress[:]); got != PrecompileAddressHex {
		t.Fatalf("PrecompileAddress = %s, want %s", got, PrecompileAddressHex)
	}
}

func TestSignThenVerifyAcceptsAndTamperingIsRejected(t *testing.T) {
	key := mustKey(t, seedOf(1))
	msg := bytes.Repeat([]byte{0x42}, 32)
	for name, sign := range map[string]func([]byte) ([]byte, error){"hedged": key.Sign, "deterministic": key.SignDeterministic} {
		sig, err := sign(msg)
		if err != nil || len(sig) != SigLen {
			t.Fatalf("%s: len=%d err=%v", name, len(sig), err)
		}
		if ok, err := Verify(key.PublicKey(), msg, sig); err != nil || !ok {
			t.Fatalf("%s: valid signature rejected (%v)", name, err)
		}
		badMsg := append(bytes.Clone(msg), 1)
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

func TestSignAcceptsEmptyAndLongMessages(t *testing.T) {
	key := mustKey(t, seedOf(3))
	for _, msg := range [][]byte{nil, bytes.Repeat([]byte{7}, 4096)} {
		sig, err := key.Sign(msg)
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := Verify(key.PublicKey(), msg, sig); err != nil || !ok {
			t.Fatalf("len %d: rejected (%v)", len(msg), err)
		}
	}
}

func TestHedgedSignaturesDifferAndDeterministicRepeats(t *testing.T) {
	key := mustKey(t, seedOf(4))
	msg := []byte("repeatable")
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
	for _, n := range []int{0, 31, 33, 64} {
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
	sig, _ := a.Sign([]byte("x"))
	if ok, _ := Verify(a.PublicKey(), []byte("x"), sig); !ok {
		t.Fatal("generated key does not verify its own signature")
	}
}

func TestSigningKeyFromBytesRoundTripsAndChecksThePublicKey(t *testing.T) {
	key := mustKey(t, seedOf(7))
	if len(key.Bytes()) != SKLen {
		t.Fatalf("signing key is %d bytes", len(key.Bytes()))
	}
	parsed, err := SigningKeyFromBytes(key.Bytes(), key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Bytes(), key.Bytes()) || !bytes.Equal(parsed.PublicKey(), key.PublicKey()) {
		t.Fatal("round trip changed the key")
	}
	if _, err := SigningKeyFromBytes(key.Bytes(), mustKey(t, seedOf(8)).PublicKey()); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("mismatching public key: err = %v", err)
	}
	if _, err := SigningKeyFromBytes(key.Bytes()[:SKLen-1], key.PublicKey()); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short signing key: err = %v", err)
	}
	if _, err := SigningKeyFromBytes(key.Bytes(), key.PublicKey()[:PKLen-1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short public key: err = %v", err)
	}
}

func TestStringDoesNotLeakTheSigningKey(t *testing.T) {
	key := mustKey(t, seedOf(9))
	for _, s := range []string{key.String(), strings.TrimSpace(sprint(key))} {
		if strings.Contains(s, hex.EncodeToString(key.Bytes()[:32])) || len(s) > 80 {
			t.Fatalf("printed key looks like it contains secret material: %s", s)
		}
	}
}

func sprint(v interface{ String() string }) string { return v.String() }

func TestVerifyRejectsWrongLengthsWithTypedErrors(t *testing.T) {
	key := mustKey(t, seedOf(10))
	sig, _ := key.Sign([]byte("m"))
	if _, err := Verify(key.PublicKey()[:PKLen-1], []byte("m"), sig); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short pk: %v", err)
	}
	if _, err := Verify(key.PublicKey(), []byte("m"), sig[:SigLen-1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short sig: %v", err)
	}
}

func TestEncodeVerifyInputLayoutAndDecodeRoundTrip(t *testing.T) {
	key := mustKey(t, seedOf(11))
	msg := bytes.Repeat([]byte{0x42}, 32)
	sig, _ := key.SignDeterministic(msg)
	input, err := EncodeVerifyInput(key.PublicKey(), sig, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(input) != MinInputLen+len(msg) {
		t.Fatalf("calldata is %d bytes", len(input))
	}
	if !bytes.Equal(input[:PKLen], key.PublicKey()) || !bytes.Equal(input[PKLen:MinInputLen], sig) || !bytes.Equal(input[MinInputLen:], msg) {
		t.Fatal("calldata is not pk || sig || msg")
	}
	pk, s, m, err := DecodeVerifyInput(input)
	if err != nil || !bytes.Equal(pk, key.PublicKey()) || !bytes.Equal(s, sig) || !bytes.Equal(m, msg) {
		t.Fatalf("decode did not invert encode (%v)", err)
	}
	if ok, err := VerifyInput(input); err != nil || !ok {
		t.Fatalf("VerifyInput = %v, %v", ok, err)
	}
	input[len(input)-1] ^= 1
	if ok, err := VerifyInput(input); err != nil || ok {
		t.Fatalf("VerifyInput accepted a tampered message (%v, %v)", ok, err)
	}
	if _, _, _, err := DecodeVerifyInput(input[:MinInputLen-1]); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short input: %v", err)
	}
	if _, err := EncodeVerifyInput(key.PublicKey()[:1], sig, msg); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short pk: %v", err)
	}
	if _, err := EncodeVerifyInput(key.PublicKey(), sig[:1], msg); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("short sig: %v", err)
	}
	empty, err := EncodeVerifyInput(key.PublicKey(), sig, nil)
	if err != nil || len(empty) != MinInputLen {
		t.Fatalf("empty message calldata: len=%d err=%v", len(empty), err)
	}
}

func TestEstimateGasFollowsTheMeteredFormula(t *testing.T) {
	for n, want := range map[int]uint64{-5: 9000, 0: 9000, 1: 9006, 32: 9006, 33: 9012, 64: 9012, 65: 9018, 4096: 9000 + 6*128} {
		if got := EstimateGas(n); got != want {
			t.Errorf("EstimateGas(%d) = %d, want %d", n, got, want)
		}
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

type acvpKeyGen struct {
	TestGroups []struct {
		ParameterSet string
		Tests        []struct {
			TcID         int
			Seed, Pk, Sk string
		}
	}
}

func TestNISTACVPKeyGenVectors(t *testing.T) {
	var file acvpKeyGen
	loadVectors(t, "acvp_mldsa65_keygen.json", &file)
	n := 0
	for _, g := range file.TestGroups {
		if g.ParameterSet != "ML-DSA-65" {
			t.Fatalf("unexpected parameter set %s", g.ParameterSet)
		}
		for _, v := range g.Tests {
			key := mustKey(t, unhex(t, v.Seed))
			if !bytes.Equal(key.PublicKey(), unhex(t, v.Pk)) {
				t.Errorf("tcId %d: public key differs", v.TcID)
			}
			if !bytes.Equal(key.Bytes(), unhex(t, v.Sk)) {
				t.Errorf("tcId %d: signing key differs", v.TcID)
			}
			if _, err := SigningKeyFromBytes(unhex(t, v.Sk), unhex(t, v.Pk)); err != nil {
				t.Errorf("tcId %d: signing key import: %v", v.TcID, err)
			}
			n++
		}
	}
	if n != 25 {
		t.Fatalf("ran %d keygen vectors, want 25", n)
	}
}

func TestNISTACVPSigVerVectorsWithEmptyContext(t *testing.T) {
	var file struct {
		TestGroups []struct {
			ParameterSet string
			Tests        []struct {
				TcID                                    int
				TestPassed                              bool
				Pk, Message, Context, Signature, Reason string
			}
		}
	}
	loadVectors(t, "acvp_mldsa65_sigver.json", &file)
	ran := 0
	for _, g := range file.TestGroups {
		for _, v := range g.Tests {
			if v.Context != "" {
				continue // the precompile only supports the empty context
			}
			ok, err := Verify(unhex(t, v.Pk), unhex(t, v.Message), unhex(t, v.Signature))
			if (err == nil && ok) != v.TestPassed {
				t.Errorf("tcId %d (%s): got ok=%v err=%v, want pass=%v", v.TcID, v.Reason, ok, err, v.TestPassed)
			}
			ran++
		}
	}
	if ran == 0 {
		t.Fatal("no empty-context sigVer vectors ran")
	}
}

func TestWycheproofVerifyVectorsWithEmptyContext(t *testing.T) {
	var file struct {
		TestGroups []struct {
			PublicKey string
			Tests     []struct {
				TcID                   int
				Comment, Msg, Sig, Ctx string
				Result                 string
			}
		}
	}
	loadVectors(t, "wycheproof_mldsa_65_verify_test.json", &file)
	ran, valid := 0, 0
	for _, g := range file.TestGroups {
		for _, v := range g.Tests {
			if v.Ctx != "" {
				continue
			}
			want := v.Result == "valid"
			ok, err := Verify(unhex(t, g.PublicKey), unhex(t, v.Msg), unhex(t, v.Sig))
			// Wrong-length keys and signatures are typed errors, i.e. invalid.
			if (err == nil && ok) != want {
				t.Errorf("tcId %d (%s): got ok=%v err=%v, want valid=%v", v.TcID, v.Comment, ok, err, want)
			}
			ran++
			if want {
				valid++
			}
		}
	}
	if ran == 0 || valid == 0 {
		t.Fatalf("ran %d vectors, %d valid", ran, valid)
	}
}

// fixtureKey is the TEST-ONLY key for seed 0x00..0x1f, the same fixture as the Rust and JS tests.
func fixtureKey(t *testing.T) (*SigningKey, []byte) {
	t.Helper()
	seed := make([]byte, SeedLen)
	msg := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
		msg[i] = 0xa0 + byte(i)
	}
	return mustKey(t, seed), msg
}

func TestSigningKeyFromBytesRejectsCorruptedTr(t *testing.T) {
	key, _ := fixtureKey(t)
	for _, pos := range []int{trOffset, trOffset + trLen - 1} {
		sk := key.Bytes()
		sk[pos] ^= 0x01
		if _, err := SigningKeyFromBytes(sk, key.PublicKey()); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("tr flip at %d: got %v, want ErrInvalidKey", pos, err)
		}
	}
}

func TestEtaCoefficientsInRange(t *testing.T) {
	if !etaCoefficientsInRange([]byte{0x00, 0x88, 0x18, 0x81}) {
		t.Error("in-range coefficients rejected")
	}
	for _, packed := range [][]byte{{0x00, 0x09}, {0x90, 0x00}, {0xff}} {
		if etaCoefficientsInRange(packed) {
			t.Errorf("%x: out-of-range coefficient accepted", packed)
		}
	}
	if s1Offset+s1s2Len+6*416 != SKLen {
		t.Fatal("s1 / s2 layout does not match the signing key length")
	}
}

// selfConsistentKey returns sk with byte pos set to b, together with the public key recomputed
// from it and the matching tr: a key that passes the public key and tr checks.
func selfConsistentKey(t *testing.T, sk []byte, pos int, b byte) (badSK, badPK []byte) {
	t.Helper()
	badSK = append([]byte(nil), sk...)
	badSK[pos] = b
	var private mldsa65.PrivateKey
	if err := private.UnmarshalBinary(badSK); err != nil {
		t.Fatal(err)
	}
	badPK = private.Public().(*mldsa65.PublicKey).Bytes()
	copy(badSK[trOffset:trOffset+trLen], shake256(badPK, trLen))
	return badSK, badPK
}

func TestSigningKeyFromBytesRejectsOutOfRangeCoefficients(t *testing.T) {
	key, _ := fixtureKey(t)
	sk := key.Bytes()
	s2Offset := s1Offset + 5*128
	cases := []struct {
		name string
		pos  int
		set  func(byte) byte
	}{
		{"s1 first low nibble", s1Offset, func(b byte) byte { return b | 0x0f }},
		{"s1 last high nibble", s2Offset - 1, func(b byte) byte { return b | 0xf0 }},
		{"s2 first low nibble", s2Offset, func(b byte) byte { return b | 0x0f }},
		{"s2 last high nibble", s1Offset + s1s2Len - 1, func(b byte) byte { return b | 0xf0 }},
	}
	for _, c := range cases {
		b := c.set(sk[c.pos])
		if b == sk[c.pos] {
			t.Fatalf("%s: test must change the key", c.name)
		}
		// Even a self-consistent key (public key and tr recomputed) must be rejected.
		badSK, badPK := selfConsistentKey(t, sk, c.pos, b)
		if _, err := SigningKeyFromBytes(badSK, badPK); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s (self-consistent): err = %v, want ErrInvalidKey", c.name, err)
		}
		bad := append([]byte(nil), sk...)
		bad[c.pos] = b
		if _, err := SigningKeyFromBytes(bad, key.PublicKey()); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: err = %v, want ErrInvalidKey", c.name, err)
		}
	}
}

func TestSignatureFailingSelfVerificationIsAnError(t *testing.T) {
	key, msg := fixtureKey(t)
	// TEST-ONLY corruption of t0, which the import checks cannot detect. With this key and
	// message the deterministic signature would not verify.
	sk := key.Bytes()
	sk[1550] ^= 0x55
	corrupted, err := SigningKeyFromBytes(sk, key.PublicKey())
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if _, err := corrupted.SignDeterministic(msg); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("SignDeterministic: got %v, want ErrInvalidKey", err)
	}
	for i := 0; i < 10; i++ {
		sig, err := corrupted.Sign(msg)
		if err != nil {
			if !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("Sign: got %v, want ErrInvalidKey", err)
			}
			continue
		}
		if ok, _ := Verify(key.PublicKey(), msg, sig); !ok {
			t.Fatal("Sign returned a signature that does not verify")
		}
	}
}

func TestSelfVerificationIsIndependentOfThePrivateKeyTr(t *testing.T) {
	seedKey, msg := fixtureKey(t)
	imported, err := SigningKeyFromBytes(seedKey.Bytes(), seedKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]*SigningKey{"KeyFromSeed": seedKey, "SigningKeyFromBytes": imported} {
		// TEST-ONLY: corrupt tr inside the in-memory private key after construction, which no
		// import check can see. If the verification key shared the private key's tr (as CIRCL's
		// own public key object does), the self-check would pass and return a bad signature.
		sk := key.Bytes()
		sk[trOffset] ^= 0x01
		if err := key.private.UnmarshalBinary(sk); err != nil {
			t.Fatal(err)
		}
		if _, err := key.SignDeterministic(msg); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("%s: SignDeterministic got %v, want ErrInvalidKey", name, err)
		}
	}
}
