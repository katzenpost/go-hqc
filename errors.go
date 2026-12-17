package hqc

import "errors"

// Sentinel errors returned by Parse and Decapsulate functions.
var (
	// ErrInvalidKeySize is returned when a key byte slice has the wrong length.
	ErrInvalidKeySize = errors.New("hqc: invalid key size")

	// ErrInvalidCiphertextSize is returned when a ciphertext byte slice has the wrong length.
	ErrInvalidCiphertextSize = errors.New("hqc: invalid ciphertext size")

	// ErrDestroyed is returned when operating on a key that has been destroyed.
	ErrDestroyed = errors.New("hqc: key has been destroyed")

	// ErrKeyMismatch was returned when the public key embedded in a v5.0
	// secret key did not match the one derived from its seed.
	//
	// Deprecated: since HQC v5.1 the decapsulation key is the 32-byte seed
	// with nothing embedded to cross-check, so this error is never returned.
	// It is kept so existing code that compares against it still compiles.
	ErrKeyMismatch = errors.New("hqc: secret key internal consistency check failed")
)
