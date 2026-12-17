# Upstream Reference

## Official HQC

| Field | Value |
|-------|-------|
| Algorithm | HQC (Hamming Quasi-Cyclic) |
| Source | Official HQC reference implementation |
| Repository | https://gitlab.com/pqc-hqc/hqc/ |
| Tag | v5.1.1 (2026-12-16) |
| Commit | `0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f` |
| Specification | HQC v5.1 (https://pqc-hqc.org/resources.html) |
| NIST status | Selected for standardization (FIPS 207 pending) |

go-hqc implements the v5.1.1 reference (`src/ref`, `src/common`) and matches
its KAT files (`kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp`) byte for byte.
v5.1.0 (`06567ccb`, 2026-10-26) introduced the wire-format changes; v5.1.1
adds constant-time and portability fixes only and leaves the KATs unchanged.

## Changes from v5.0 (earlier go-hqc releases)

From the official CHANGELOG and the v5.0.0..v5.1.1 diff:

| Change | Reference commit | go-hqc |
|--------|------------------|--------|
| Weights w, w_r, w_e: 66/75/75 -> 67/76/76, 100/114/114 -> 101/114/114, 131/149/149 -> 132/150/150 | b1dc633f | `params.go` |
| GF(2^8) polynomial 0x11D -> 0x11B, primitive element 2 -> 3; new RS generator polynomials | 6d66bb71 | `gf.go`, `tables.go`, `params.go` |
| RM(1,7) generator matrix and decoder bit order | 5900d912 | `reed_muller.go` |
| Keygen sampler: per-candidate branch-free rejection and duplicate checks | cefbc8c2 | `vector.go` |
| XOF domain separator: `xof_init` absorbs the seed only; the KEM seed XOF absorbs seed_kem \|\| k | 46c4dd12 | `seedexpander.go`, `hqc_internal.go` |
| Compressed decapsulation key: dk_kem = 32-byte seed_kem (was ek \|\| seed_dk \|\| sigma \|\| seed_kem) | df88ba62, d63f22ea | `hqc_internal.go`, `hqc{128,192,256}.go` |
| RS decoding: message-only Chien search and batched Forney inversion (replaces the additive FFT) | 938bfe14 | `reed_solomon.go` (`fft.go` removed) |
| v5.1.1 constant-time fixes (masks in vector.c, gf.c, reed_muller.c find_peaks) | 1daed75, 6cb4aec, 99a0cf8, 7c83fa3 | branch-free Go equivalents, checked with `go tool objdump` |

Sizes (bytes): public key and ciphertext are unchanged (2241/4433,
4514/8978, 7237/14421); the decapsulation key is 32 bytes for every
parameter set (was 2321/4602/7333). Every KAT output differs from v5.0.

## Tracking

Automated weekly check via GitHub Actions (`.github/workflows/check-upstream.yml`).
Opens an issue if new tags appear beyond v5.1.1 or the `next-release` branch
moves past the pinned commit.

Manual check:

```sh
go run tools/check-upstream/main.go
```
