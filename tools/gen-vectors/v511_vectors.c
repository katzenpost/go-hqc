/*
 * v511_vectors.c - Generate go-hqc test vectors from the official HQC v5.1.1
 * reference implementation (https://gitlab.com/pqc-hqc/hqc, tag v5.1.1,
 * commit 0b97cb0c70eed06fe1763eeb9b9ef301574b9e8f).
 *
 * randombytes() is provided here: SHAKE256(entropy || 0x00), squeezed
 * directly. This is the construction of the reference's
 * tests/common/randombytes.c (randombytes_seed) and of go-hqc's KATRNG.
 *
 * Outputs (one parameter set per build, selected by the include paths):
 *   stdout: JSON object with implicit-rejection vectors
 *   stderr: accumulated SHAKE128 hashes over N KEM cycles, one
 *           "<tier> <hex>" line per tier
 *
 * Usage: see tools/gen-vectors/README.md.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fips202.h"
#include "hqc-kem.h"

#define N_BYTES ((CRYPTO_PUBLICKEYBYTES) - 32) /* ceil(n/8) */

static shake256incctx rng_ctx;

static void rng_seed(const uint8_t *seed, size_t len) {
    uint8_t domain = 0;
    shake256_inc_init(&rng_ctx);
    shake256_inc_absorb(&rng_ctx, seed, len);
    shake256_inc_absorb(&rng_ctx, &domain, 1);
    shake256_inc_finalize(&rng_ctx);
}

int randombytes(uint8_t *out, size_t outlen) {
    shake256_inc_squeeze(out, outlen, &rng_ctx);
    return 0;
}

static void print_hex(FILE *f, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) fprintf(f, "%02x", data[i]);
}

/*
 * Implicit-rejection vectors. Entropy for case i is i repeated 48 times.
 * Cases tamper with a valid ciphertext: 0 flips bit 0 of u, 1 flips bit 0 of
 * v, 2 flips the top bit of the salt, 3 sets the highest bit of the last
 * byte of u (a bit position >= n, outside the vector), 4 replaces the whole
 * ciphertext with SHAKE output. ss_reject is the decapsulation result
 * (K_bar); ss_valid is the honest shared secret, recorded to check that
 * they differ.
 */
static int generate_rejection(void) {
    uint8_t entropy[48];
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss[CRYPTO_BYTES];
    uint8_t ss_rej[CRYPTO_BYTES];
    const int cases = 5;

    printf("  \"rejection\": [\n");
    for (int i = 0; i < cases; i++) {
        memset(entropy, i, sizeof entropy);
        rng_seed(entropy, sizeof entropy);
        hqc_kem_keygen(pk, sk);
        hqc_kem_encaps(ss, ct, pk);

        switch (i) {
            case 0: ct[0] ^= 0x01; break;
            case 1: ct[N_BYTES] ^= 0x01; break;
            case 2: ct[CRYPTO_CIPHERTEXTBYTES - 1] ^= 0x80; break;
            case 3: ct[N_BYTES - 1] |= 0x80; break;
            case 4: randombytes(ct, CRYPTO_CIPHERTEXTBYTES); break;
        }

        hqc_kem_decaps(ss_rej, sk, ct);
        if (memcmp(ss, ss_rej, CRYPTO_BYTES) == 0) {
            fprintf(stderr, "FATAL: case %d was not rejected\n", i);
            return 1;
        }

        printf("    {\"case\": %d, \"sk\": \"", i);
        print_hex(stdout, sk, CRYPTO_SECRETKEYBYTES);
        printf("\", \"ct\": \"");
        print_hex(stdout, ct, CRYPTO_CIPHERTEXTBYTES);
        printf("\", \"ss_valid\": \"");
        print_hex(stdout, ss, CRYPTO_BYTES);
        printf("\", \"ss_reject\": \"");
        print_hex(stdout, ss_rej, CRYPTO_BYTES);
        printf("\"}%s\n", i < cases - 1 ? "," : "");
    }
    printf("  ]\n");
    return 0;
}

/*
 * Accumulated hashes: per iteration, squeeze 48 bytes of keygen entropy
 * from a SHAKE128 source (empty input), keygen; squeeze 48 bytes of encaps
 * entropy, encaps; decaps. pk, sk, ct, ss_enc and ss_dec are absorbed into a
 * SHAKE128 accumulator, and a 32-byte squeeze of a finalized copy is
 * printed at each tier.
 */
static int generate_accumulated(long max_tier) {
    long tiers[] = {10, 100, 1000, 10000, 100000, 1000000};
    int num_tiers = 6;
    int tier_idx = 0;

    shake128incctx source;
    shake128_inc_init(&source);
    shake128_inc_finalize(&source);

    shake128incctx accum;
    shake128_inc_init(&accum);

    uint8_t entropy[48];
    uint8_t pk[CRYPTO_PUBLICKEYBYTES];
    uint8_t sk[CRYPTO_SECRETKEYBYTES];
    uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
    uint8_t ss_enc[CRYPTO_BYTES];
    uint8_t ss_dec[CRYPTO_BYTES];

    for (long i = 0; i < max_tier; i++) {
        shake128_inc_squeeze(entropy, 48, &source);
        rng_seed(entropy, 48);
        hqc_kem_keygen(pk, sk);
        shake128_inc_absorb(&accum, pk, CRYPTO_PUBLICKEYBYTES);
        shake128_inc_absorb(&accum, sk, CRYPTO_SECRETKEYBYTES);

        shake128_inc_squeeze(entropy, 48, &source);
        rng_seed(entropy, 48);
        hqc_kem_encaps(ss_enc, ct, pk);
        shake128_inc_absorb(&accum, ct, CRYPTO_CIPHERTEXTBYTES);
        shake128_inc_absorb(&accum, ss_enc, CRYPTO_BYTES);

        hqc_kem_decaps(ss_dec, sk, ct);
        if (memcmp(ss_enc, ss_dec, CRYPTO_BYTES) != 0) {
            fprintf(stderr, "FATAL: decapsulation mismatch at iteration %ld\n", i);
            return 1;
        }
        shake128_inc_absorb(&accum, ss_dec, CRYPTO_BYTES);

        if (tier_idx < num_tiers && (i + 1) == tiers[tier_idx]) {
            shake128incctx snapshot;
            uint8_t hash[32];
            memcpy(&snapshot, &accum, sizeof snapshot);
            shake128_inc_finalize(&snapshot);
            shake128_inc_squeeze(hash, 32, &snapshot);
            fprintf(stderr, "%ld ", tiers[tier_idx]);
            print_hex(stderr, hash, 32);
            fprintf(stderr, "\n");
            fflush(stderr);
            tier_idx++;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    long max_tier = argc > 1 ? atol(argv[1]) : 100000;

    printf("{\n");
    printf("  \"param_set\": \"%s\",\n", CRYPTO_ALGNAME);
    printf("  \"source\": \"https://gitlab.com/pqc-hqc/hqc tag v5.1.1\",\n");
    if (generate_rejection() != 0) return 1;
    printf("}\n");
    fflush(stdout);

    return generate_accumulated(max_tier);
}
