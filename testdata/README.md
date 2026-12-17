# Test Vectors

All vectors come from the official HQC v5.1.1 reference implementation
(https://gitlab.com/pqc-hqc/hqc, tag v5.1.1, commit `0b97cb0c`).

| File | Source | Test |
|------|--------|------|
| kat/kat.json | SHA-256 of `kats/ref/hqc-{1,3,5}/PQCkemKAT_32.rsp` (whole file and each of the 100 records), made by `tools/kat-hashes` | `TestOfficialKAT` regenerates all 300 records with NIST's AES-256 CTR DRBG and compares |
| rs/hqc-{1,3,5}.rs.tv.gz | gzip of `kats/rs/hqc-{1,3,5}/rs.tv` (800 samples each, 8 scenarios) | `TestRSOfficialVectors` checks encoding, syndromes, sigma, error positions and decoding |
| rejection.json | `tools/gen-vectors/v511_vectors.c` linked against the reference: 5 tampered ciphertexts per parameter set and the reference's decapsulation output | `TestRejectionVectors` |
| accumulated.json | `tools/gen-vectors/v511_vectors.c`: SHAKE128 accumulated hashes over N keygen/encaps/decaps cycles (N = 10 .. 100,000) | `TestAccumulated*` (100 by default, `GOHQC_ACCUMULATED=N`) |

The full KAT response files (8.4 MB) are not committed. To diff against
them directly, point `HQC_KAT_DIR` at a checkout of the reference:

```sh
git clone https://gitlab.com/pqc-hqc/hqc /tmp/hqc && git -C /tmp/hqc checkout v5.1.1
HQC_KAT_DIR=/tmp/hqc go test -run TestOfficialKAT -v
```

Regeneration of the hash file and of the C-generated vectors is described in
`tools/gen-vectors/README.md`.
