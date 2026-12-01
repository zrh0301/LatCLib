/* Full ten-record ICCS schedule. Expected SHA-256 comes from the pinned
 * upstream kem-20/kat.sha256, not from this implementation's own outputs. */
#include "frost.h"
#include "ngcc/drng.h"
#include "test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>

static int kat_rng(void *ctx, uint8_t *out, size_t n)
{
    return get_random_number((DRNG_ctx *)ctx, out, (unsigned long long)n * 8);
}
static void hex(FILE *f, const char *label, const uint8_t *p, size_t n)
{
    fputs(label, f);
    for (size_t i = 0; i < n; ++i) fprintf(f, "%02X", p[i]);
    fputc('\n', f);
}
int main(void)
{
    uint8_t nonce[64], seed[64], pk[PQC_FROST_PK_BYTES], sk[PQC_FROST_SK_BYTES];
    uint8_t ct[PQC_FROST_CT_BYTES], ss[16], opened[16];
    DRNG_ctx seeds, algorithm;
    char digest[65];
    int result = 1;
    FILE *f = pqc_test_tmpfile();
    if (f == NULL || pqc_test_sha256_selftest() != 0) goto done;
    for (size_t i = 0; i < sizeof(nonce); i += 4) memcpy(nonce + i, "seed", 4);
    if (init_random_number(&seeds, nonce, sizeof(nonce))) goto done;
    for (int count = 0; count < 10; ++count) {
        if (get_random_number(&seeds, seed, 512) ||
            init_random_number(&algorithm, seed, sizeof(seed))) goto done;
        fprintf(f, "Count = %d\nSeed_Len = 64\n", count);
        hex(f, "Seed = ", seed, 64);
        if (pqc_frost_keypair_rng(pk, sk, kat_rng, &algorithm)) goto done;
        fprintf(f, "PK_Len = %d\n", PQC_FROST_PK_BYTES);
        hex(f, "PK = ", pk, sizeof(pk));
        fprintf(f, "SK_Len = %d\n", PQC_FROST_SK_BYTES);
        hex(f, "SK = ", sk, sizeof(sk));
        if (pqc_frost_encaps_rng(ct, ss, pk, kat_rng, &algorithm) ||
            pqc_frost_decaps(opened, ct, sk) || memcmp(ss, opened, 16)) goto done;
        fprintf(f, "CT_Len = %d\n", PQC_FROST_CT_BYTES);
        hex(f, "CT = ", ct, sizeof(ct));
        fprintf(f, "SS_Len = 16\n");
        hex(f, "SS = ", ss, sizeof(ss));
        fputc('\n', f);
    }
    if (pqc_test_kat_digest(f, 0, digest) != 0) goto done;
    if (strcmp(digest, "a567ff14e10a4fe5d1939f3652f5dc061e8a85a26eda346bc7b5b32088fe9c52")) {
        fprintf(stderr, "Frost official KAT SHA-256 mismatch: %s\n", digest);
        goto done;
    }
    puts("MAMBA-Frost-128: all 10 official KAT records match SHA-256");
    result = 0;
done:
    if (f != NULL && fclose(f) != 0) result = 1;
    return result;
}
