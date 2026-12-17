// Package slhdsa is the Go SDK for the XLayer SLH-DSA verifier precompile: SLH-DSA-SHA2-128s
// (FIPS 205) key generation, signing, verification and precompile calldata encoding.
//
// It wraps Cloudflare CIRCL's slhdsa package. Signing and verification are pure FIPS 205
// with an empty context string, which is what the precompile verifies.
package slhdsa

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// Sizes of the SLH-DSA-SHA2-128s objects and of the precompile's input and output.
const (
	// SeedLen is the key generation seed: sk_seed(16) || sk_prf(16) || pk_seed(16).
	SeedLen = 48
	// PKLen is the length of a public key (pk_seed || pk_root).
	PKLen = 32
	// SKLen is the length of a signing key (sk_seed || sk_prf || pk_seed || pk_root).
	SKLen = 64
	// MsgLen is the length of the message the precompile signs and verifies (a digest).
	MsgLen = 32
	// SigLen is the length of a signature.
	SigLen = 7856
	// InputLen is the precompile input: pk(32) || msg(32) || sig(7856).
	InputLen = PKLen + MsgLen + SigLen
	// OutputLen is the length of the precompile's result word.
	OutputLen = 32
)

// PrecompileGas is the precompile's flat gas cost, charged on every call.
const PrecompileGas uint64 = 30000

// PrecompileAddressHex is the precompile address as a 0x-prefixed hex string.
const PrecompileAddressHex = "0x786c617965720000000000000000000000000101"

// PrecompileAddress is the SLH-DSA verifier precompile address.
var PrecompileAddress = [20]byte{
	0x78, 0x6c, 0x61, 0x79, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01,
}

var (
	// ErrInvalidLength is returned (wrapped) when an input has the wrong length.
	ErrInvalidLength = errors.New("invalid length")
	// ErrInvalidKey is returned when a signing key is inconsistent.
	ErrInvalidKey = errors.New("invalid key")
	// ErrInvalidOutput is returned when a 32-byte precompile result is neither 0 nor 1.
	ErrInvalidOutput = errors.New("invalid precompile output")
)

func invalidLength(what string, want, got int) error {
	return fmt.Errorf("%w: %s is %d bytes, want %d", ErrInvalidLength, what, got, want)
}

// SigningKey is an SLH-DSA-SHA2-128s signing key. Go cannot reliably zeroize memory, so keep
// keys short-lived and store only the seed or signing key in a secret manager.
type SigningKey struct {
	private slhdsa.PrivateKey
	public  []byte
}

// KeyFromSeed deterministically derives a key pair from sk_seed || sk_prf || pk_seed (48 bytes)
// with FIPS 205 slh_keygen_internal. The seed is secret key material. The caller's slice is
// not modified.
func KeyFromSeed(seed []byte) (*SigningKey, error) {
	if len(seed) != SeedLen {
		return nil, invalidLength("seed", SeedLen, len(seed))
	}
	// CIRCL's GenerateKey reads sk_seed, sk_prf and pk_seed in that order, 16 bytes each.
	public, private, err := slhdsa.GenerateKey(bytes.NewReader(seed), slhdsa.SHA2_128s)
	if err != nil {
		return nil, err
	}
	pk, err := public.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &SigningKey{private: private, public: pk}, nil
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

// SigningKeyFromBytes imports a 64-byte signing key. The public key part is recomputed from
// the seeds and a mismatching key is rejected.
func SigningKeyFromBytes(sk []byte) (*SigningKey, error) {
	if len(sk) != SKLen {
		return nil, invalidLength("signing key", SKLen, len(sk))
	}
	key, err := KeyFromSeed(sk[:SeedLen])
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(key.public, sk[SeedLen-16:]) {
		return nil, fmt.Errorf("%w: public key part does not match the seeds", ErrInvalidKey)
	}
	return key, nil
}

// PublicKey returns a copy of the 32-byte public key.
func (k *SigningKey) PublicKey() []byte { return append([]byte(nil), k.public...) }

// Bytes returns the 64-byte signing key. Treat it as secret.
func (k *SigningKey) Bytes() []byte {
	sk, err := k.private.MarshalBinary()
	if err != nil {
		return nil
	}
	return sk
}

// String prints only the public key, never the signing key.
func (k *SigningKey) String() string {
	return "slhdsa.SigningKey{public: 0x" + hex.EncodeToString(k.public) + "}"
}

// Sign signs a 32-byte message with pure slh-sign and an empty context. It is hedged: fresh
// randomness per signature, the FIPS 205 default.
func (k *SigningKey) Sign(msg []byte) ([]byte, error) {
	if len(msg) != MsgLen {
		return nil, invalidLength("message", MsgLen, len(msg))
	}
	return slhdsa.SignRandomized(&k.private, rand.Reader, slhdsa.NewMessage(msg), nil)
}

// SignDeterministic is like Sign but with opt_rand = pk_seed: the same key and message always
// give the same signature. Use it for tests and reproducible output only.
func (k *SigningKey) SignDeterministic(msg []byte) ([]byte, error) {
	if len(msg) != MsgLen {
		return nil, invalidLength("message", MsgLen, len(msg))
	}
	return slhdsa.SignDeterministic(&k.private, slhdsa.NewMessage(msg), nil)
}

// Verify is pure slh-verify with an empty context, the same check the precompile performs.
// Wrong-length inputs are an error; a well-formed but invalid signature returns false.
func Verify(pk, msg, sig []byte) (bool, error) {
	if len(pk) != PKLen {
		return false, invalidLength("public key", PKLen, len(pk))
	}
	if len(msg) != MsgLen {
		return false, invalidLength("message", MsgLen, len(msg))
	}
	if len(sig) != SigLen {
		return false, invalidLength("signature", SigLen, len(sig))
	}
	public := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
	if err := public.UnmarshalBinary(pk); err != nil {
		return false, err
	}
	return slhdsa.Verify(&public, slhdsa.NewMessage(msg), sig, nil), nil
}

// EncodeVerifyInput builds the 7920-byte precompile calldata pk(32) || msg(32) || sig(7856).
// Note the field order differs from the ML-DSA precompile.
func EncodeVerifyInput(pk, msg, sig []byte) ([]byte, error) {
	if len(pk) != PKLen {
		return nil, invalidLength("public key", PKLen, len(pk))
	}
	if len(msg) != MsgLen {
		return nil, invalidLength("message", MsgLen, len(msg))
	}
	if len(sig) != SigLen {
		return nil, invalidLength("signature", SigLen, len(sig))
	}
	input := make([]byte, 0, InputLen)
	input = append(input, pk...)
	input = append(input, msg...)
	return append(input, sig...), nil
}

// DecodeVerifyInput splits precompile calldata into public key, message and signature.
// The returned slices alias input.
func DecodeVerifyInput(input []byte) (pk, msg, sig []byte, err error) {
	if len(input) != InputLen {
		return nil, nil, nil, invalidLength("input", InputLen, len(input))
	}
	return input[:PKLen], input[PKLen : PKLen+MsgLen], input[PKLen+MsgLen:], nil
}

// VerifyInput verifies precompile calldata locally.
func VerifyInput(input []byte) (bool, error) {
	pk, msg, sig, err := DecodeVerifyInput(input)
	if err != nil {
		return false, err
	}
	return Verify(pk, msg, sig)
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
