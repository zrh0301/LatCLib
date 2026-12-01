/* Complete ten-record ICCS schedule and pinned independent original-source baseline SHA-256. */
#include "../../alg/ngcc_mito/internal.h"
#include "ngcc/drng.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>
static int drng_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx, out, (unsigned long long)n * 8); }
static void hex(FILE *f, const char *name, const uint8_t *p, size_t n)
{
    fprintf(f, "%s = ", name);
    for (size_t i = 0; i < n; ++i) fprintf(f, "%02X", p[i]);
    fputc('\n', f);
}
static int generate(FILE *f)
{
    uint8_t nonce[64], seed[64], pk[3908], sk[4052], ct[5796], ss[64], recovered[64];
    DRNG_ctx seeds, algorithm;
    for (unsigned i = 0; i < 64; i += 4) memcpy(nonce + i, "seed", 4);
    if (init_random_number(&seeds, nonce, sizeof(nonce))) return -1;
    for (unsigned i = 0; i < 10; ++i) {
        if (get_random_number(&seeds, seed, 512) ||
            init_random_number(&algorithm, seed, sizeof(seed))) return -1;
        fprintf(f, "Count = %u\nSeed_Len = 64\n", i); hex(f,"Seed",seed,sizeof(seed));
        if (pqc_mito_keypair_with_rng(pk,3908,sk,4052,drng_bytes,&algorithm)) return -1;
        fprintf(f, "PK_Len = 3908\n"); hex(f,"PK",pk,sizeof(pk));
        fprintf(f, "SK_Len = 4052\n"); hex(f,"SK",sk,sizeof(sk));
        if (pqc_mito_encaps_with_rng(ct,5796,ss,64,pk,3908,drng_bytes,&algorithm)) return -1;
        fprintf(f, "CT_Len = 5796\n"); hex(f,"CT",ct,sizeof(ct));
        fprintf(f, "SS_Len = 64\n"); hex(f,"SS",ss,sizeof(ss));
        if (pqc_mito_decaps_checked(recovered,64,ct,5796,sk,4052) || memcmp(ss,recovered,64)) return -1;
        fputc('\n',f);
    }
    return ferror(f) ? -1 : 0;
}
int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--emit") == 0) return generate(stdout) != 0;
    if (pqc_test_sha256_selftest()) return 1;
    FILE *f = pqc_test_tmpfile();
    if (f == NULL) return 1;
    char digest[65];
    int rc = generate(f);
    if (rc == 0) {
        pqc_test_sha256_t h; uint8_t block[4096]; size_t n;
        pqc_test_sha256_init(&h);
        if (fseek(f,0,SEEK_SET)) rc=-1;
        while (rc==0 && (n=fread(block,1,sizeof(block),f))!=0) pqc_test_sha256_update(&h,block,n);
        if(ferror(f)) rc=-1;
        pqc_test_sha256_final(&h,digest);
    }
    if (rc == 0 && strcmp(digest,"9b77f2b9efbce7a587c0200632993ad625e6af00fcfcc34fe4c735392afa147b")) {
        fprintf(stderr,"Mito KAT mismatch: %s\n",digest); rc = -1;
    }
    if (fclose(f)) rc = -1;
    if (rc == 0) puts("Mito-128: all 10 independent original-source baseline records match");
    return rc != 0;
}
