# go-hqc

[![Go Tests](https://github.com/katzenpost/go-hqc/actions/workflows/ci.yml/badge.svg)](https://github.com/katzenpost/go-hqc/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/katzenpost/go-hqc.svg)](https://pkg.go.dev/github.com/katzenpost/go-hqc)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Pure Go implementation of **HQC** (Hamming Quasi-Cyclic), a code-based
Key Encapsulation Mechanism selected by NIST for standardization as a backup
to ML-KEM (lattice-based). Different cryptographic foundation: if lattice
assumptions break, HQC remains secure.

**This module implements HQC v5.1.1**: the official reference implementation
at https://gitlab.com/pqc-hqc/hqc tag v5.1.1 (commit `0b97cb0c`, specification
v5.1). It matches the reference's Known Answer Tests byte for byte for HQC-1,
HQC-3 and HQC-5 (all 300 records of `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`).

This is the [katzenpost](https://github.com/katzenpost) fork of
[shurlinet/go-hqc](https://github.com/shurlinet/go-hqc), which implements
HQC v5.0. The fork updates the implementation to v5.1.1 and changes the
module path to `github.com/katzenpost/go-hqc`. v5.1 changed the wire format
(see [Changes from v5.0](#changes-from-v50)), so keys and ciphertexts do not
interoperate with shurlinet/go-hqc or other v5.0 implementations.

NIST [selected HQC](https://csrc.nist.gov/projects/post-quantum-cryptography)
for standardization (March 2025) as
[FIPS 207](https://csrc.nist.gov/presentations/2025/fips-207-hqc-kem).
The formal standard is not yet published; the wire format may change again
when it is.

> **Warning**
>
> * This library has not received any formal audit
> * While we use Go's standard library cryptographic primitives (`crypto/sha3`, `crypto/subtle`), it is up to **you** to evaluate whether they meet your security and integrity requirements
> * **Pre-FIPS:** implements the HQC v5.1.1 specification/reference. API may change with FIPS 207. v0.x API is explicitly unstable

## Install

```
go get github.com/katzenpost/go-hqc
```

Requires Go 1.26+ (for `crypto/sha3`).

## Usage

```go
package main

import (
    "bytes"
    "fmt"
    "log"

    "github.com/katzenpost/go-hqc"
)

func main() {
    // Generate a keypair.
    dk, err := hqc.GenerateKey128()
    if err != nil {
        log.Fatal(err)
    }
    defer dk.Destroy()

    // Encapsulate: peer gets the public key and produces shared secret + ciphertext.
    sharedSecret, ciphertext := dk.EncapsulationKey().Encapsulate()

    // Decapsulate: owner recovers the shared secret from ciphertext.
    recovered, err := dk.Decapsulate(ciphertext)
    if err != nil {
        log.Fatal(err)
    }

    fmt.Printf("match: %v, length: %d bytes\n",
        bytes.Equal(sharedSecret, recovered), len(sharedSecret))
}
```

## Features

- Pure Go, zero external dependencies (uses `crypto/sha3` from stdlib)
- Three parameter sets: HQC-128 (HQC-1, Level 1), HQC-192 (HQC-3, Level 3), HQC-256 (HQC-5, Level 5)
- API follows Go `crypto/mlkem` pattern (typed per-param-set keys)
- Constant-time decapsulation path (sampling, Reed-Muller and Reed-Solomon decoding, FO comparison)
- Secret key zeroing via `Destroy()` (all persistent secret material)
- 32-byte decapsulation keys (v5.1 compressed `dk_kem = seed_kem`); `ParseDecapsulationKey128` re-derives the key pair
- Deterministic encapsulation for testing (`EncapsulateWithEntropy` / `hqctest` sub-package, mirrors `crypto/mlkem/mlkemtest`)
- Concurrent-safe: `Decapsulate` is safe for concurrent use
- Specification version check via `Version()` (returns `"v5.1.1"`)

## Size Constants

| Parameter Set | Public Key | Secret Key | Ciphertext | Shared Secret | Seed |
|--------------|-----------|-----------|------------|--------------|------|
| HQC-128 | 2,241 | 32 | 4,433 | 32 | 32 |
| HQC-192 | 4,514 | 32 | 8,978 | 32 | 32 |
| HQC-256 | 7,237 | 32 | 14,421 | 32 | 32 |

All sizes in bytes. The secret (decapsulation) key is the 32-byte seed
`seed_kem`; `Bytes()` and `Seed()` return the same value.

## Changes from v5.0

The v5.0.0 -> v5.1.1 delta, all of which is implemented here (details and
reference commits in [UPSTREAM.md](UPSTREAM.md)):

- Weights (omega, omega_e = omega_r): HQC-1 67/76, HQC-3 101/114, HQC-5 132/150
- GF(2^8) defined by 0x11B with primitive element 3 (was 0x11D, 2); new Reed-Solomon generator polynomials
- New RM(1,7) generator matrix and decoder bit order
- Key-generation sampler processes each candidate without secret-dependent branches
- XOF domain separation: seeds for x/y, h and r1/r2/e are absorbed without a domain byte; the KEM seed is expanded as SHAKE256(seed_kem || k)
- Decapsulation key compressed to the 32-byte seed (was pk || seed_dk || sigma || seed_kem: 2321/4602/7333 bytes)
- Reed-Solomon decoder corrects the message part only (Chien search on k positions, batched Forney inversion); the additive FFT is gone
- v5.1.1 constant-time fixes (masked selects in the sampler, GF multiplication and Reed-Muller peak finding)

### API compatibility

The exported API is unchanged except for these behavioural breaks:

- `SecretKeySize128/192/256` are 32; `DecapsulationKeyNNN.Bytes()` returns the 32-byte seed and `ParseDecapsulationKeyNNN` accepts only that 32-byte form.
- `ErrKeyMismatch` is never returned (there is no embedded public key left to cross-check) and is marked deprecated.
- `Version()` returns `"v5.1.1"`.
- The module path is `github.com/katzenpost/go-hqc`.

## Security

- **Implicit rejection**: invalid ciphertexts produce a random-looking shared
  secret J(H(ek), sigma, c) (never an error that reveals decryption success/failure)
- **Constant time**: no secret-dependent branches or memory accesses in
  sampling, encoding/decoding, GF(2^8) or GF(2)[x] arithmetic, or the FO
  comparison and selection. Verified for amd64 and arm64 by inspecting the
  compiled code (`go tool objdump`): the only conditional branches are loop
  bounds, bounds checks and length checks on public values.
- **Remaining data-dependent timing** (same as the reference): the
  key-generation sampler draws 24-bit candidates until it has accepted omega
  distinct positions. Each candidate is processed in constant time, but the
  number of candidates drawn depends on how many were rejected (out of range,
  or a duplicate of an earlier position). This runs during key generation
  and when a decapsulation key is parsed, never in `Decapsulate`, which uses
  the cached secret vector.
- **Key zeroing**: `Destroy()` zeroes seed_kem, sigma and y via
  `//go:noinline` zero functions
- **WASM caveat**: constant-time guarantees hold for native targets (amd64,
  arm64). WASM compilation does not provide timing guarantees.
- **No fault injection or power-analysis countermeasures**: see the package
  documentation for details.

## Consumer Responsibilities

* **Call `Destroy()` on decapsulation keys** when they are no longer needed. `Destroy()` zeroes secret material. The Go garbage collector does not guarantee timely zeroing of freed memory. Dropping the key reference without calling `Destroy()` leaves secrets in memory until GC collects them.
* **Keep parsed decapsulation keys** rather than re-parsing the 32-byte key for every decapsulation: parsing re-runs key generation.
* **Do not reuse ciphertexts.** Each `Encapsulate()` call produces a fresh shared secret and ciphertext. Replaying a ciphertext to a different decapsulation key is not meaningful.
* **Validate ciphertext source.** The KEM provides implicit rejection (invalid ciphertexts produce random shared secrets), but it does not authenticate the sender. Use the shared secret to key an authenticated channel.
* **Check `Version()` programmatically** if your application needs to track which HQC specification is in use. The version string will change when FIPS 207 is implemented.

## Testing

```sh
make test              # KAT + RS vectors + rejection + property + accumulated-100
make bench             # benchmarks for all 3 param sets
make fuzz              # 30s fuzz per target, 2 targets (~1 min total)
make fuzz-long         # 5 min fuzz per target, 2 targets (~10 min total)
make lint              # go vet + staticcheck
```

### Accumulated verification tiers

Verifies N complete KEM cycles (keygen + encaps + decaps) against SHAKE128
accumulated hashes generated by the v5.1.1 C reference. One hash proves N
cycles byte-correct.

```sh
make accumulated-100   # 100 iterations (runs in make test)
make accumulated-1k    # 1,000 iterations
make accumulated-10k   # 10,000 iterations
make accumulated-100k  # 100,000 iterations (pre-release)
```

Or directly: `GOHQC_ACCUMULATED=10000 go test -run=TestAccumulated -v ./...`

### Test inventory

| Category | Description |
|----------|-------------|
| Official KAT | All 300 records of the v5.1.1 `PQCkemKAT_32.rsp` files (100 per param set), regenerated with NIST's AES-256 CTR DRBG and compared byte for byte (SHA-256 per record and per file); each record also decapsulated |
| Official RS vectors | 2,400 samples of the reference's `rs.tv` (800 per param set, 8 scenarios up to full corruption): encoding, syndromes, error locator, error positions, decoded message |
| Implicit rejection | 15 tampered ciphertexts (u, v, salt, bit beyond n, random) checked against the reference's K_bar |
| Accumulated | SHAKE128 hashes over 10 to 100,000 KEM cycles from the v5.1.1 C reference |
| Key derivation | Step-by-step re-derivation of sigma, y, x, s from seed_kem for all 3 param sets |
| Component | GF(2^8) exhaustive vs. schoolbook mod 0x11B, table recomputation, RM generator matrix, RM decoding with 31 errors/copy, RS generator roots and tables, XOF pinned outputs, sampler regression, polynomial multiplication |
| Property / edge cases | Round-trip, serialization, seed round-trip, zero/modified ciphertexts, wrong lengths, concurrency, Destroy, slice isolation, size constants |
| Fuzz | FuzzDecapsulate128, FuzzKeyRoundTrip128 |
| Benchmarks | Keygen/Encaps/Decaps per param set |

Test data provenance: [testdata/README.md](testdata/README.md).

## Examples

| Example | Description |
|---------|-------------|
| [`examples/basic/`](examples/basic/) | HQC-128 key exchange (generate, encapsulate, decapsulate) |
| [`examples/serialization/`](examples/serialization/) | Key persistence (Bytes/Parse, Seed/New, EK round-trip) |

## Dependencies

None. go-hqc uses only the Go standard library (`crypto/sha3`, `crypto/subtle`,
`crypto/rand`). Zero external module dependencies.

| Dependency | Purpose |
|-----------|---------|
| Go 1.26+ | Required for `crypto/sha3` |

## Upstream Tracking

Source: official HQC v5.1.1 (https://gitlab.com/pqc-hqc/hqc/). See
[UPSTREAM.md](UPSTREAM.md) for the pinned commit, the v5.0 -> v5.1.1 delta and
FIPS 207 status.

## AI Transparency

The original library was developed with AI assistance ([Claude](https://claude.ai))
by its author, who made every design decision and reviewed every line. The
v5.1.1 update in this fork was also written with AI assistance and is checked
against the official v5.1.1 KATs, Reed-Solomon vectors and C-generated
rejection and accumulated vectors.

## Acknowledgments

- The HQC authors and former PQClean contributors for the clean
  portable C reference implementations (public domain)
- Carlos Aguilar Melchor, Nicolas Aragon, Slim Bettaieb, Loic Bidoux, Olivier
  Blazy, Jurjen Bos, Jean-Christophe Deneuville, Philippe Gaborit, Edoardo
  Persichetti, Jean-Marc Robert, Pascal Veron, Gilles Zemor, and the HQC
  design team for creating the algorithm
- Satinderjit Singh, author of [shurlinet/go-hqc](https://github.com/shurlinet/go-hqc), from which this fork derives

## References

- [HQC specification](https://pqc-hqc.org) - official HQC website; the v5.1 specification is at https://pqc-hqc.org/resources.html
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography) - NIST PQC standardization project (HQC selected as backup KEM alongside ML-KEM)
- [FIPS 207](https://csrc.nist.gov/presentations/2025/fips-207-hqc-kem) - HQC standardization (not yet published)
- [HQC official](https://gitlab.com/pqc-hqc/hqc/) - official reference implementation (v5.1.1)

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Satinderjit Singh (upstream
author); the fork keeps the upstream copyright and license.

HQC reference code is public domain. See
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
