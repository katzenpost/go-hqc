# Vector Generation

`v511_vectors.c` links against the official HQC v5.1.1 reference and prints
the implicit-rejection vectors (stdout, JSON) and the accumulated hashes
(stderr, one `<tier> <hash>` line per tier) used by the Go tests.
`../kat-hashes` hashes the reference's own KAT files.

## Build and run

```sh
git clone https://gitlab.com/pqc-hqc/hqc /tmp/hqc && git -C /tmp/hqc checkout v5.1.1
R=/tmp/hqc
for P in 1 3 5; do
  cc -O2 -std=c11 \
    -I$R/src/common -I$R/src/common/hqc-$P -I$R/src/ref -I$R/src/ref/hqc-$P -I$R/lib/fips202 \
    tools/gen-vectors/v511_vectors.c \
    $R/src/common/code.c $R/src/common/crypto_memset.c $R/src/common/hqc-kem.c $R/src/common/symmetric.c \
    $R/src/ref/gf.c $R/src/ref/gf2x.c $R/src/ref/hqc.c $R/src/ref/parsing.c \
    $R/src/ref/reed_muller.c $R/src/ref/reed_solomon.c $R/src/ref/vector.c \
    $R/lib/fips202/fips202.c -o v511_vectors_hqc$P
  ./v511_vectors_hqc$P 100000 > rejection_hqc$P.json 2> accumulated_hqc$P.txt
done

go run tools/kat-hashes/main.go /tmp/hqc > testdata/kat/kat.json
```

`testdata/rejection.json` maps `hqc-128`, `hqc-192` and `hqc-256` to the
three `rejection_hqcP.json` objects; `testdata/accumulated.json` holds the
hashes from `accumulated_hqcP.txt`. The argument is the highest tier
(10, 100, 1000, 10000, 100000 or 1000000).

The deterministic RNG is SHAKE256(entropy || 0x00), squeezed directly: the
construction of the reference's `tests/common/randombytes.c` and of the Go
tests' `KATRNG`.
