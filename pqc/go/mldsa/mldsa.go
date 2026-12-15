// Package mldsa is the Go SDK for the XLayer ML-DSA verifier precompile: ML-DSA-65 (FIPS 204)
// key generation, signing, verification, precompile calldata encoding and gas estimation.
//
// It wraps Cloudflare CIRCL's mldsa65 package. Signing and verification are pure FIPS 204
// ML-DSA with an empty context string, which is what the precompile verifies.
package mldsa

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/xof"
)

// Sizes of the ML-DSA-65 objects and of the precompile's input and output.
const (
	// SeedLen is the length of the FIPS 204 key generation seed (xi).
	SeedLen = mldsa65.SeedSize
	// PKLen is the length of a public key (rho || t1).
	PKLen = mldsa65.PublicKeySize
	// SKLen is the length of a signing key (rho || K || tr || s1 || s2 || t0).
	SKLen = mldsa65.PrivateKeySize
	// SigLen is the length of a signature.
	SigLen = mldsa65.SignatureSize
	// MinInputLen is the shortest precompile input: pk || sig with an empty message.
	MinInputLen = PKLen + SigLen
	// OutputLen is the length of the precompile's result word.
	OutputLen = 32
)

// Precompile pricing. The schedule is not final; read these constants instead of hardcoding them.
const (
	// BaseGas is the fixed part of the precompile's gas cost.
	BaseGas uint64 = 9000
	// GasPerWord is charged per 32-byte word of the message.
	GasPerWord uint64 = 6
)

// Layout of the signing key fields checked on import: tr = SHAKE256(pk, 64) follows rho and K.
const (
	trOffset = 64
	trLen    = 64
)

// PrecompileAddressHex is the precompile address as a 0x-prefixed hex string.
const PrecompileAddressHex = "0x786c617965720000000000000000000000000100"

// PrecompileAddress is the ML-DSA verifier precompile address.
var PrecompileAddress = [20]byte{
	0x78, 0x6c, 0x61, 0x79, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
}

var (
	// ErrInvalidLength is returned (wrapped) when an input has the wrong length.
	ErrInvalidLength = errors.New("invalid length")
	// ErrInvalidKey is returned when a signing key does not match its public key, or when a
	// signature made with it fails self-verification.
	ErrInvalidKey = errors.New("invalid key")
	// ErrInvalidOutput is returned when a 32-byte precompile result is neither 0 nor 1.
	ErrInvalidOutput = errors.New("invalid precompile output")
)

func invalidLength(what string, want, got int) error {
	return fmt.Errorf("%w: %s is %d bytes, want %d", ErrInvalidLength, what, got, want)
}

// SigningKey is an ML-DSA-65 signing key. Go cannot reliably zeroize memory, so keep keys
// short-lived and store only the 32-byte seed in a secret manager.
type SigningKey struct {
	private *mldsa65.PrivateKey
	parsed  *mldsa65.PublicKey
	public  []byte
}

// KeyFromSeed deterministically derives a key pair from a 32-byte seed with FIPS 204
// ML-DSA.KeyGen_internal. The seed is secret key material. The caller's slice is not modified.
func KeyFromSeed(seed []byte) (*SigningKey, error) {
	if len(seed) != SeedLen {
		return nil, invalidLength("seed", SeedLen, len(seed))
	}
	var fixed [SeedLen]byte
	copy(fixed[:], seed)
	public, private := mldsa65.NewKeyFromSeed(&fixed)
	clear(fixed[:])
	pk := public.Bytes()
	parsed, err := parsePublic(pk)
	if err != nil {
		return nil, err
	}
	return &SigningKey{private: private, parsed: parsed, public: pk}, nil
}

// Generate creates a random key pair from the OS CSPRNG.
func Generate() (*SigningKey, error) {
	var seed [SeedLen]byte
	defer clear(seed[:])
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return KeyFromSeed(seed[:])
}

// SigningKeyFromBytes imports a 4032-byte signing key. An ML-DSA signing key does not contain
// its public key, so the matching public key is required. The public key recomputed from the
// signing key must equal pk, and the signing key's tr field must equal SHAKE256(pk, 64).
// Corruption these checks cannot see (for example of t0) is caught when signing: see Sign.
func SigningKeyFromBytes(sk, pk []byte) (*SigningKey, error) {
	if len(sk) != SKLen {
		return nil, invalidLength("signing key", SKLen, len(sk))
	}
	if len(pk) != PKLen {
		return nil, invalidLength("public key", PKLen, len(pk))
	}
	private := new(mldsa65.PrivateKey)
	if err := private.UnmarshalBinary(sk); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	derived, ok := private.Public().(*mldsa65.PublicKey)
	if !ok || !bytes.Equal(derived.Bytes(), pk) {
		return nil, fmt.Errorf("%w: signing key does not match the public key", ErrInvalidKey)
	}
	// The recomputed public key does not cover tr, which signing hashes into every signature.
	if !bytes.Equal(sk[trOffset:trOffset+trLen], shake256(pk, trLen)) {
		return nil, fmt.Errorf("%w: signing key tr does not match the public key", ErrInvalidKey)
	}
	parsed, err := parsePublic(pk)
	if err != nil {
		return nil, err
	}
	return &SigningKey{private: private, parsed: parsed, public: append([]byte(nil), pk...)}, nil
}

// PublicKey returns a copy of the 1952-byte public key.
func (k *SigningKey) PublicKey() []byte { return append([]byte(nil), k.public...) }

// Bytes returns the 4032-byte signing key. Treat it as secret.
func (k *SigningKey) Bytes() []byte { return k.private.Bytes() }

// String prints only a public key prefix, never the signing key.
func (k *SigningKey) String() string {
	return "mldsa.SigningKey{public: 0x" + hex.EncodeToString(k.public[:8]) + "...}"
}

// Sign signs msg (any length; a 32-byte digest is recommended) with pure ML-DSA.Sign and an
// empty context. It is hedged: fresh randomness per signature, as FIPS 204 recommends. Every
// signature is verified under the key's public key before it is returned; one that does not
// verify (a corrupted key or a fault during signing) is an ErrInvalidKey error.
func (k *SigningKey) Sign(msg []byte) ([]byte, error) { return k.sign(msg, true) }

// SignDeterministic is like Sign but with rnd = 0^32: the same key and message always give
// the same signature. Use it for tests and reproducible output only. Like Sign, it verifies
// the signature before returning it.
func (k *SigningKey) SignDeterministic(msg []byte) ([]byte, error) { return k.sign(msg, false) }

func (k *SigningKey) sign(msg []byte, hedged bool) ([]byte, error) {
	sig := make([]byte, SigLen)
	if err := mldsa65.SignTo(k.private, msg, nil, hedged, sig); err != nil {
		return nil, err
	}
	if !mldsa65.Verify(k.parsed, msg, nil, sig) {
		return nil, fmt.Errorf("%w: signature failed self-verification", ErrInvalidKey)
	}
	return sig, nil
}

// parsePublic parses pk into a verification key that shares nothing with the signing key.
// CIRCL's NewKeyFromSeed and PrivateKey.Public return a public key whose tr and matrix A point
// into the private key, so verifying with it would reuse the private key's tr. Parsing the
// bytes recomputes tr = SHAKE256(pk, 64) and A from pk, which is what the precompile does.
func parsePublic(pk []byte) (*mldsa65.PublicKey, error) {
	p := new(mldsa65.PublicKey)
	if err := p.UnmarshalBinary(pk); err != nil {
		return nil, err
	}
	return p, nil
}

func shake256(data []byte, n int) []byte {
	h := xof.SHAKE256.New()
	_, _ = h.Write(data)
	out := make([]byte, n)
	_, _ = h.Read(out)
	return out
}

// Verify is pure ML-DSA.Verify with an empty context, the same check the precompile performs.
// Wrong-length pk or sig is an error; a well-formed but invalid signature returns false.
func Verify(pk, msg, sig []byte) (bool, error) {
	if len(pk) != PKLen {
		return false, invalidLength("public key", PKLen, len(pk))
	}
	if len(sig) != SigLen {
		return false, invalidLength("signature", SigLen, len(sig))
	}
	var public mldsa65.PublicKey
	if err := public.UnmarshalBinary(pk); err != nil {
		return false, err
	}
	return mldsa65.Verify(&public, msg, nil, sig), nil
}

// EncodeVerifyInput builds the precompile calldata pk(1952) || sig(3309) || msg,
// MinInputLen + len(msg) bytes. Note the field order differs from the SLH-DSA precompile.
func EncodeVerifyInput(pk, sig, msg []byte) ([]byte, error) {
	if len(pk) != PKLen {
		return nil, invalidLength("public key", PKLen, len(pk))
	}
	if len(sig) != SigLen {
		return nil, invalidLength("signature", SigLen, len(sig))
	}
	input := make([]byte, 0, MinInputLen+len(msg))
	input = append(input, pk...)
	input = append(input, sig...)
	return append(input, msg...), nil
}

// DecodeVerifyInput splits precompile calldata into public key, signature and message.
// The returned slices alias input.
func DecodeVerifyInput(input []byte) (pk, sig, msg []byte, err error) {
	if len(input) < MinInputLen {
		return nil, nil, nil, fmt.Errorf("%w: input is %d bytes, want at least %d", ErrInvalidLength, len(input), MinInputLen)
	}
	return input[:PKLen], input[PKLen:MinInputLen], input[MinInputLen:], nil
}

// VerifyInput verifies precompile calldata locally.
func VerifyInput(input []byte) (bool, error) {
	pk, sig, msg, err := DecodeVerifyInput(input)
	if err != nil {
		return false, err
	}
	return Verify(pk, msg, sig)
}

// EstimateGas returns the precompile gas for a message of msgLen bytes:
// BaseGas + GasPerWord * ceil(msgLen / 32). A 32-byte digest costs 9006.
func EstimateGas(msgLen int) uint64 {
	if msgLen < 0 {
		msgLen = 0
	}
	words := (uint64(msgLen) + 31) / 32
	return BaseGas + GasPerWord*words
}

// DecodeOutput reads the precompile's 32-byte result word: 0x..01 is true, 0x..00 is false.
// Empty output (for example from a failed call) is ErrInvalidLength; any other word is
// ErrInvalidOutput.
func DecodeOutput(output []byte) (bool, error) {
	if len(output) != OutputLen {
		return false, invalidLength("precompile output", OutputLen, len(output))
	}
	for _, b := range output[:OutputLen-1] {
		if b != 0 {
			return false, ErrInvalidOutput
		}
	}
	switch output[OutputLen-1] {
	case 1:
		return true, nil
	case 0:
		return false, nil
	}
	return false, ErrInvalidOutput
}
