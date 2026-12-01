/* All ten ICCS signature KAT records. The upstream nolen SHA-256 is
 * 015a3de43929b31c80cc69eaf2a96df39be16b4dda3e6c7ee651682d9aa9f99b.
 * The length fields are intentionally blank in the submitted Octarine vector.
 * Canonicalization and expected SHA-256 follow the pinned upstream harness.
 */
#include "sign.h"
#include "test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex(FILE *f, const char *name, const uint8_t *data, size_t length)
{
    fputs(name, f);
    for (size_t i = 0; i < length; ++i) fprintf(f, "%02X", data[i]);
    fputc('\n', f);
}

static int generate(FILE *f)
{
    uint8_t seed_nonce[64], msg_nonce[64], seed[64], message[128];
    uint8_t pk[RRLWR_SIGN_PK_LEN], sk[RRLWR_SIGN_SK_LEN], sig[RRLWR_SIGN_SIG_LEN];
    DRNG_ctx seed_rng, msg_rng, algorithm_rng;
    unsigned long long plen = 0, klen = 0, slen = 0;
    for (size_t i = 0; i < 64; ++i) {
        seed_nonce[i] = (uint8_t)"seed"[i % 4];
        msg_nonce[i] = (uint8_t)"msg"[i % 3];
    }
    if (init_random_number(&seed_rng, seed_nonce, 64) ||
        init_random_number(&msg_rng, msg_nonce, 64)) return 1;
    for (unsigned count = 0; count < 10; ++count) {
        size_t mlen = 56 + 8 * count;
        if (get_random_number(&seed_rng, seed, 512) ||
            get_random_number(&msg_rng, message, mlen * 8) ||
            init_random_number(&algorithm_rng, seed, 64) ||
            sig_keygen(pk, &plen, sk, &klen, &algorithm_rng) ||
            sig_sign(sk, klen, message, mlen, sig, &slen, &algorithm_rng) ||
            sig_verify(pk, plen, sig, slen, message, mlen)) return 1;
        if (plen != sizeof(pk) || klen != sizeof(sk) || slen != sizeof(sig)) return 1;
        fprintf(f, "Count = %u\nSeed_Len = 64\n", count);
        hex(f, "Seed = ", seed, sizeof(seed));
        fputs("PK_Len = \n", f); hex(f, "PK = ", pk, sizeof(pk));
        fputs("SK_Len = \n", f); hex(f, "SK = ", sk, sizeof(sk));
        fprintf(f, "M_Len = %zu\n", mlen); hex(f, "M = ", message, mlen);
        fputs("Sn_Len = \n", f); hex(f, "Sn = ", sig, sizeof(sig));
        fputc('\n', f);
    }
    return ferror(f) != 0;
}

int main(int argc, char **argv)
{
    FILE *f = argc == 3 && strcmp(argv[1], "--export") == 0 ? fopen(argv[2], "wb+") : pqc_test_tmpfile();
    char digest[65];
    int status = 1;
    static const char expected[] = "015a3de43929b31c80cc69eaf2a96df39be16b4dda3e6c7ee651682d9aa9f99b";
    if (!f) return 1;
    if (generate(f) || fflush(f) || fseek(f, 0, SEEK_SET)) goto cleanup;
    if (pqc_test_sha256_selftest() || pqc_test_kat_digest(f, 1, digest)) goto cleanup;
    if (argc == 3 && strcmp(argv[1], "--export") == 0) { status = 0; goto cleanup; }
    if (strcmp(digest, expected)) {
        fprintf(stderr, "Octarine KAT digest mismatch: %s\n", digest);
        goto cleanup;
    }
    status = 0;
    puts("Octarine-128: all 10 official KAT records match");
cleanup:
    if (fclose(f)) status = 1;
    return status;
}
