/* Full author 0.0.2 published KAT, pinned commit a07ae2984e4f8b051afe3a40563c639d0d03d0b4. */
#include "internal.h"
#include "ngcc/drng.h"
#include "test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>

static int drng(void *ctx, uint8_t *out, size_t n)
{
    return get_random_number(ctx, out, n * 8);
}
static void hex(FILE *f, const char *name, const uint8_t *data, size_t n)
{
    fprintf(f, "%s", name);
    for (size_t i = 0; i < n; ++i) fprintf(f, "%02X", data[i]);
    fputc('\n', f);
}
static int generate(FILE *f)
{
    DRNG_ctx seeds, messages, algorithm;
    uint8_t seed_nonce[64], msg_nonce[64], seed[64], message[128];
    uint8_t pk[CHINITH_PK_BYTES], sk[CHINITH_SK_BYTES], sig[CHINITH_SIG_BYTES];
    for (size_t i = 0; i < 64; ++i) {
        seed_nonce[i] = (uint8_t)"seed"[i % 4];
        msg_nonce[i] = (uint8_t)"msg"[i % 3];
    }
    if (init_random_number(&seeds, seed_nonce, 64) ||
        init_random_number(&messages, msg_nonce, 64)) return 1;
    for (unsigned count = 0; count < 10; ++count) {
        size_t mlen = 56 + 8 * count, siglen = 0;
        if (drng(&seeds, seed, 64) || drng(&messages, message, mlen) ||
            init_random_number(&algorithm, seed, 64) ||
            pqc_ngcc_chinith_keypair_rng(pk, sizeof(pk), sk, sizeof(sk), drng, &algorithm) ||
            pqc_ngcc_chinith_signature_rng(sig, sizeof(sig), &siglen, message, mlen, sk, sizeof(sk), drng, &algorithm) ||
            pqc_ngcc_chinith_verify(sig, siglen, message, mlen, pk, sizeof(pk))) return 1;
        fprintf(f, "Count = %u\nSeed_Len = 64\n", count);
        hex(f, "Seed = ", seed, 64);
        fprintf(f, "PK_Len = %u\n", CHINITH_PK_BYTES); hex(f, "PK = ", pk, CHINITH_PK_BYTES);
        fprintf(f, "SK_Len = %u\n", CHINITH_SK_BYTES); hex(f, "SK = ", sk, CHINITH_SK_BYTES);
        fprintf(f, "M_Len = %zu\n", mlen); hex(f, "M = ", message, mlen);
        fprintf(f, "Sn_Len = %zu\n", siglen); hex(f, "Sn = ", sig, siglen);
        fputc('\n', f);
    }
    return ferror(f) != 0;
}
int main(int argc, char **argv)
{
    FILE *f = argc == 3 && !strcmp(argv[1], "--export") ? fopen(argv[2], "wb+") : pqc_test_tmpfile();
    const char *expected = "05c73e2e3d4db7bb77be7af0b3f68e2b3c19e83f73831d1a4b967634f896069e";
    char digest[65];
    int status = 1;
    if (!f) return 1;
    if (generate(f) || fflush(f) || pqc_test_sha256_selftest() ||
        pqc_test_kat_digest(f, 0, digest)) goto cleanup;
    if (strcmp(digest, expected)) {
        fprintf(stderr, "Chinith KAT digest mismatch: %s\n", digest);
        goto cleanup;
    }
    puts("Chinith-SM4th-d3-128f-tight-v0.0.2: all 10 official revised complete baseline records match");
    status = 0;
cleanup:
    if (fclose(f)) status = 1;
    return status;
}
