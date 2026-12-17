package hqc

import (
	"crypto/rand"
	"io"
)

// HQC-256 key and ciphertext sizes (HQC v5.1.1, HQC-5).
const (
	PublicKeySize256    = 7237  // 32 + ceil(57637/8)
	SecretKeySize256    = 32    // dk_kem = seed_kem (v5.1 compressed decapsulation key)
	CiphertextSize256   = 14421 // ceil(57637/8) + ceil(57600/8) + 16
	SharedSecretSize256 = 32
	SeedSize256         = 32 // seed_kem (32 bytes)
)

// DecapsulationKey256 is an HQC-256 decapsulation (secret) key.
type DecapsulationKey256 struct {
	dk *decapsulationKey
}

// EncapsulationKey256 is an HQC-256 encapsulation (public) key.
type EncapsulationKey256 struct {
	ek *encapsulationKey
}

// GenerateKey256 generates a new HQC-256 keypair using crypto/rand.
// The error return exists for API consistency; it currently never errors
// (panics on entropy failure, matching crypto/mlkem).
func GenerateKey256() (*DecapsulationKey256, error) {
	dk, err := generateKeyFromRand(params256)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey256{dk: dk}, nil
}

// NewDecapsulationKey256 creates a decapsulation key from a 32-byte seed
// (seed_kem). In HQC v5.1 the seed is the serialized decapsulation key, so
// this is equivalent to [ParseDecapsulationKey256].
func NewDecapsulationKey256(seed []byte) (*DecapsulationKey256, error) {
	dk, err := newDecapsulationKeyFromSeed(params256, seed)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey256{dk: dk}, nil
}

// ParseDecapsulationKey256 parses a 32-byte serialized decapsulation key
// (dk_kem = seed_kem) and re-derives the key pair from it.
func ParseDecapsulationKey256(data []byte) (*DecapsulationKey256, error) {
	if len(data) != SecretKeySize256 {
		return nil, ErrInvalidKeySize
	}
	dk, err := parseDecapsulationKeyInternal(params256, data)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey256{dk: dk}, nil
}

// ParseEncapsulationKey256 parses a 7237-byte public key.
func ParseEncapsulationKey256(data []byte) (*EncapsulationKey256, error) {
	ek, err := parseEncapsulationKeyInternal(params256, data)
	if err != nil {
		return nil, err
	}
	return &EncapsulationKey256{ek: ek}, nil
}

// Encapsulate generates a shared key and an associated ciphertext.
// Panics if the system random number generator fails.
func (ek *EncapsulationKey256) Encapsulate() (sharedSecret, ciphertext []byte) {
	ct, ss := encapsulate(params256, ek.ek, rand.Reader)
	return ss, ct
}

// Decapsulate decrypts a ciphertext and returns the shared secret.
// Always returns a 32-byte shared secret (implicit rejection via sigma).
func (dk *DecapsulationKey256) Decapsulate(ciphertext []byte) ([]byte, error) {
	return decapsulate(params256, dk.dk, ciphertext)
}

// EncapsulationKey returns the public key corresponding to this secret key.
// The returned key is independent and survives Destroy.
func (dk *DecapsulationKey256) EncapsulationKey() *EncapsulationKey256 {
	return &EncapsulationKey256{ek: dk.dk.ek}
}

// Bytes returns the 32-byte serialized decapsulation key (dk_kem = seed_kem).
// Returns nil after [DecapsulationKey256.Destroy].
func (dk *DecapsulationKey256) Bytes() []byte {
	return dk.dk.seedBytes()
}

// Seed returns the 32-byte seed_kem. In HQC v5.1 this is the same value as
// [DecapsulationKey256.Bytes].
// Returns nil after [DecapsulationKey256.Destroy].
func (dk *DecapsulationKey256) Seed() []byte {
	return dk.dk.seedBytes()
}

// Destroy zeroes all secret key material (seed_kem, sigma, y).
// After Destroy, Decapsulate returns [ErrDestroyed] and Bytes/Seed return nil.
// The corresponding [EncapsulationKey256] remains valid (public data only).
// Dropping the key reference without calling Destroy leaves secret material
// in memory until garbage collected. Double Destroy is safe.
func (dk *DecapsulationKey256) Destroy() {
	dk.dk.destroy()
}

// Bytes returns the 7237-byte public key.
func (ek *EncapsulationKey256) Bytes() []byte {
	out := make([]byte, len(ek.ek.pk))
	copy(out, ek.ek.pk)
	return out
}

// EncapsulateWithEntropy performs deterministic encapsulation using the
// provided reader for randomness. For testing and vector generation only.
//
// The reader must supply exactly 48 bytes: 32 bytes of m, then 16 bytes of
// salt, each taken with a single read (as the reference's two randombytes
// calls). Panics if the reader fails, matching
// [EncapsulationKey256.Encapsulate] behavior.
//
// Using a predictable entropy source in production completely defeats the
// IND-CCA2 security of the KEM.
func (ek *EncapsulationKey256) EncapsulateWithEntropy(r io.Reader) (sharedSecret, ciphertext []byte) {
	ct, ss := encapsulate(params256, ek.ek, r)
	return ss, ct
}
