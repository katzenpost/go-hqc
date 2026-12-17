package hqc

import (
	"crypto/rand"
	"io"
)

// HQC-192 key and ciphertext sizes (HQC v5.1.1, HQC-3).
const (
	PublicKeySize192    = 4514 // 32 + ceil(35851/8)
	SecretKeySize192    = 32   // dk_kem = seed_kem (v5.1 compressed decapsulation key)
	CiphertextSize192   = 8978 // ceil(35851/8) + ceil(35840/8) + 16
	SharedSecretSize192 = 32
	SeedSize192         = 32 // seed_kem (32 bytes)
)

// DecapsulationKey192 is an HQC-192 decapsulation (secret) key.
type DecapsulationKey192 struct {
	dk *decapsulationKey
}

// EncapsulationKey192 is an HQC-192 encapsulation (public) key.
type EncapsulationKey192 struct {
	ek *encapsulationKey
}

// GenerateKey192 generates a new HQC-192 keypair using crypto/rand.
// The error return exists for API consistency; it currently never errors
// (panics on entropy failure, matching crypto/mlkem).
func GenerateKey192() (*DecapsulationKey192, error) {
	dk, err := generateKeyFromRand(params192)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey192{dk: dk}, nil
}

// NewDecapsulationKey192 creates a decapsulation key from a 32-byte seed
// (seed_kem). In HQC v5.1 the seed is the serialized decapsulation key, so
// this is equivalent to [ParseDecapsulationKey192].
func NewDecapsulationKey192(seed []byte) (*DecapsulationKey192, error) {
	dk, err := newDecapsulationKeyFromSeed(params192, seed)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey192{dk: dk}, nil
}

// ParseDecapsulationKey192 parses a 32-byte serialized decapsulation key
// (dk_kem = seed_kem) and re-derives the key pair from it.
func ParseDecapsulationKey192(data []byte) (*DecapsulationKey192, error) {
	if len(data) != SecretKeySize192 {
		return nil, ErrInvalidKeySize
	}
	dk, err := parseDecapsulationKeyInternal(params192, data)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey192{dk: dk}, nil
}

// ParseEncapsulationKey192 parses a 4514-byte public key.
func ParseEncapsulationKey192(data []byte) (*EncapsulationKey192, error) {
	ek, err := parseEncapsulationKeyInternal(params192, data)
	if err != nil {
		return nil, err
	}
	return &EncapsulationKey192{ek: ek}, nil
}

// Encapsulate generates a shared key and an associated ciphertext.
// Panics if the system random number generator fails.
func (ek *EncapsulationKey192) Encapsulate() (sharedSecret, ciphertext []byte) {
	ct, ss := encapsulate(params192, ek.ek, rand.Reader)
	return ss, ct
}

// Decapsulate decrypts a ciphertext and returns the shared secret.
// Always returns a 32-byte shared secret (implicit rejection via sigma).
func (dk *DecapsulationKey192) Decapsulate(ciphertext []byte) ([]byte, error) {
	return decapsulate(params192, dk.dk, ciphertext)
}

// EncapsulationKey returns the public key corresponding to this secret key.
// The returned key is independent and survives Destroy.
func (dk *DecapsulationKey192) EncapsulationKey() *EncapsulationKey192 {
	return &EncapsulationKey192{ek: dk.dk.ek}
}

// Bytes returns the 32-byte serialized decapsulation key (dk_kem = seed_kem).
// Returns nil after [DecapsulationKey192.Destroy].
func (dk *DecapsulationKey192) Bytes() []byte {
	return dk.dk.seedBytes()
}

// Seed returns the 32-byte seed_kem. In HQC v5.1 this is the same value as
// [DecapsulationKey192.Bytes].
// Returns nil after [DecapsulationKey192.Destroy].
func (dk *DecapsulationKey192) Seed() []byte {
	return dk.dk.seedBytes()
}

// Destroy zeroes all secret key material (seed_kem, sigma, y).
// After Destroy, Decapsulate returns [ErrDestroyed] and Bytes/Seed return nil.
// The corresponding [EncapsulationKey192] remains valid (public data only).
// Dropping the key reference without calling Destroy leaves secret material
// in memory until garbage collected. Double Destroy is safe.
func (dk *DecapsulationKey192) Destroy() {
	dk.dk.destroy()
}

// Bytes returns the 4514-byte public key.
func (ek *EncapsulationKey192) Bytes() []byte {
	out := make([]byte, len(ek.ek.pk))
	copy(out, ek.ek.pk)
	return out
}

// EncapsulateWithEntropy performs deterministic encapsulation using the
// provided reader for randomness. For testing and vector generation only.
//
// The reader must supply exactly 40 bytes: 24 bytes of m, then 16 bytes of
// salt, each taken with a single read (as the reference's two randombytes
// calls). Panics if the reader fails, matching
// [EncapsulationKey192.Encapsulate] behavior.
//
// Using a predictable entropy source in production completely defeats the
// IND-CCA2 security of the KEM.
func (ek *EncapsulationKey192) EncapsulateWithEntropy(r io.Reader) (sharedSecret, ciphertext []byte) {
	ct, ss := encapsulate(params192, ek.ek, r)
	return ss, ct
}
