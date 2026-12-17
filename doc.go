// Package hqc implements the HQC (Hamming Quasi-Cyclic) Key Encapsulation
// Mechanism, a code-based post-quantum KEM selected by NIST for
// standardization as a backup to ML-KEM.
//
// This implements HQC as specified by the official HQC v5.1.1 reference
// implementation (https://gitlab.com/pqc-hqc/hqc, tag v5.1.1, specification
// v5.1) and matches its Known Answer Tests byte for byte for all three
// parameter sets. It does NOT implement the FIPS 207 standard, which is not
// yet published. Call [Version] to check the specification version
// programmatically.
//
// Three parameter sets are provided:
//   - HQC-128 (HQC-1, NIST Level 1): [GenerateKey128], [DecapsulationKey128], [EncapsulationKey128]
//   - HQC-192 (HQC-3, NIST Level 3): [GenerateKey192], [DecapsulationKey192], [EncapsulationKey192]
//   - HQC-256 (HQC-5, NIST Level 5): [GenerateKey256], [DecapsulationKey256], [EncapsulationKey256]
//
// The API follows Go's crypto/mlkem pattern: typed per-parameter-set keys,
// [EncapsulationKey128.Encapsulate] that cannot fail (panics on entropy
// failure), and implicit rejection via sigma for invalid ciphertexts.
//
// # Key Format
//
// Since HQC v5.1 the decapsulation key is the 32-byte seed seed_kem
// ([SecretKeySize128] = 32 for every parameter set). [DecapsulationKey128.Bytes]
// and [DecapsulationKey128.Seed] both return it, and
// [ParseDecapsulationKey128] and [NewDecapsulationKey128] both re-derive the
// key pair from it. Encapsulation keys and ciphertexts keep the sizes of
// v5.0, but their contents differ: v5.0 and v5.1 do not interoperate.
//
// # Deterministic Testing
//
// For test vector generation and reproducible encapsulation, use
// [EncapsulationKey128.EncapsulateWithEntropy] (or the convenience wrappers
// in the [hqctest] sub-package). These accept an [io.Reader] that supplies a
// fixed number of bytes per param set (32/40/48 for HQC-128/192/256),
// mirroring [crypto/mlkem/mlkemtest]. Do not use deterministic encapsulation
// in production - it defeats IND-CCA2 security.
//
// # Key Lifecycle
//
// Call [DecapsulationKey128.Destroy] when a decapsulation key is no longer
// needed. Destroy zeroes all secret material (seed_kem, sigma, y).
// Dropping a DecapsulationKey reference without calling Destroy leaves secret
// material in memory until the garbage collector reclaims the object and the
// OS overwrites the pages. Go does not provide deterministic destructors.
// The corresponding [EncapsulationKey128] (public data only) remains valid
// after Destroy.
//
// # Security Properties
//
// Like the reference, the implementation avoids secret-dependent branches
// and secret-dependent memory accesses: fixed-weight sampling, Reed-Muller
// and Reed-Solomon decoding, GF(2^8) and GF(2)[x] arithmetic and the
// Fujisaki-Okamoto comparison and selection use masks. One data-dependent
// timing remains, as in the reference: the key-generation sampler draws
// candidates until it has accepted omega distinct positions, so its running
// time reveals how many candidates were rejected (out of range or
// duplicate). Each candidate is processed in constant time. Decapsulation
// does not run the sampler: it uses the secret vector cached when the key is
// generated or parsed. All secret intermediate buffers are zeroed via
// //go:noinline helpers.
//
// This implementation does not include fault injection countermeasures
// (voltage glitch, rowhammer) or power-analysis countermeasures. For
// environments where an attacker has physical access to the hardware,
// additional double-verification of the FO comparison should be added.
//
// Constant-time guarantees hold for native compilation targets (amd64, arm64).
// WASM compilation does not provide timing guarantees because the VM
// interpreter may optimize, reorder, or cache operations differently. Do not
// rely on timing safety when compiling to WASM.
//
// # Pre-FIPS Status
//
// v0.x is explicitly unstable. When FIPS 207 is published, the wire format
// may change again.
package hqc
