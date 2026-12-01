/* Full official ten-record schedule, strict digest pinned by ngcc-harness. */
#include "../../alg/ngcc_flit/internal.h"
#include "ngcc/drng.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
#include <stdio.h>
#include <string.h>
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static void hex(FILE *f, const char *label, const uint8_t *p, size_t n)
{
    fprintf(f,"%s = ",label);
    for (size_t i=0;i<n;++i) fprintf(f,"%02X",p[i]);
    fputc('\n',f);
}
static int generate(FILE *f)
{
    uint8_t nonce[64],seed[64],pk[615],sk[1351],ct[512],ss[32],got[32];
    DRNG_ctx seeds,algorithm;
    for (unsigned i=0;i<64;i+=4) memcpy(nonce+i,"seed",4);
    if (init_random_number(&seeds,nonce,64)) return -1;
    for (unsigned i=0;i<10;++i) {
        if (get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64)) return -1;
        fprintf(f,"Count = %u\nSeed_Len = 64\n",i); hex(f,"Seed",seed,64);
        if (pqc_flit_keypair_with_rng(pk,615,sk,1351,random_bytes,&algorithm)) return -1;
        fprintf(f,"PK_Len = 615\n"); hex(f,"PK",pk,615);
        fprintf(f,"SK_Len = 1351\n"); hex(f,"SK",sk,1351);
        if (pqc_flit_encaps_with_rng(ct,512,ss,32,pk,615,random_bytes,&algorithm)) return -1;
        fprintf(f,"CT_Len = 512\n"); hex(f,"CT",ct,512);
        fprintf(f,"SS_Len = 32\n"); hex(f,"SS",ss,32);
        if (pqc_flit_decaps_checked(got,32,ct,512,sk,1351)||memcmp(got,ss,32)) return -1;
        fputc('\n',f);
    }
    return ferror(f)?-1:0;
}
int main(int argc,char **argv)
{
    if (argc==2&&!strcmp(argv[1],"--emit")) return generate(stdout)!=0;
    if (pqc_test_sha256_selftest()) return 1;
    FILE *f=pqc_test_tmpfile();
    if (!f) return 1;
    char digest[65];
    int rc=generate(f);
    if (!rc) rc=pqc_test_kat_digest(f,0,digest);
    if (!rc&&strcmp(digest,"0aaf72c554c91d83f363ee34a74ddb8114082b8f52054de55d80d2cdc123404c")) {
        fprintf(stderr,"FLIT128 KAT mismatch: %s\n",digest); rc=-1;
    }
    if (fclose(f)) rc=-1;
    if (!rc) puts("FLIT128: all 10 official strict KAT records match");
    return rc!=0;
}
