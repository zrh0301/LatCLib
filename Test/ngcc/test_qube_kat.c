/* Full pinned-submission ten-record schedule, strict digest independently checked. */
#include "../../alg/ngcc_qube/internal.h"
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
    uint8_t nonce[64],seed[64],pk[3294],sk[3326],ct[3287],ss[16],got[16];
    DRNG_ctx seeds,algorithm;
    for (unsigned i=0;i<64;i+=4) memcpy(nonce+i,"seed",4);
    if (init_random_number(&seeds,nonce,64)) return -1;
    for (unsigned i=0;i<10;++i) {
        if (get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64)) return -1;
        fprintf(f,"Count = %u\nSeed_Len = 64\n",i); hex(f,"Seed",seed,64);
        if (pqc_qube_keypair_with_rng(pk,3294,sk,3326,random_bytes,&algorithm)) return -1;
        fprintf(f,"PK_Len = 3294\n"); hex(f,"PK",pk,3294);
        fprintf(f,"SK_Len = 3326\n"); hex(f,"SK",sk,3326);
        if (pqc_qube_encaps_with_rng(ct,3287,ss,16,pk,3294,random_bytes,&algorithm)) return -1;
        fprintf(f,"CT_Len = 3287\n"); hex(f,"CT",ct,3287);
        fprintf(f,"SS_Len = 16\n"); hex(f,"SS",ss,16);
        if (pqc_qube_decaps_checked(got,16,ct,3287,sk,3326)||memcmp(got,ss,16)) return -1;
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
    if (!rc&&strcmp(digest,"d20b25b8aa925c2b6204d70bb666cf48a12cd3b416c4d9f16bf93fd7eccf41a1")) {
        fprintf(stderr,"QUBE-128-reference KAT mismatch: %s\n",digest); rc=-1;
    }
    if (fclose(f)) rc=-1;
    if (!rc) puts("QUBE-128-reference: all 10 pinned-submission strict KAT records match");
    return rc!=0;
}
