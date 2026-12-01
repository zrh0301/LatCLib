/* Independent candidate-specific corrected ten-record baseline, kem-30. */
#include "../../alg/ngcc_polarlac/internal.h"
#include "test_triq_common.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
static int generate(FILE *f)
{
    uint8_t nonce[64],seed[64],pk[2522],sk[6682],ct[2970],ss[64],got[64];DRNG_ctx seeds,algorithm;
    for(unsigned i=0;i<64;i+=4)memcpy(nonce+i,"seed",4);
    if(init_random_number(&seeds,nonce,64))return -1;
    for(unsigned i=0;i<10;++i){
        if(get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64))return -1;
        fprintf(f,"Count = %u\n",i);triq_field(f,"Seed",seed,64);
        if(pqc_polarlac_keypair_with_rng(pk,2522,sk,6682,triq_random,&algorithm))return -1;
        triq_field(f,"PK",pk,2522);triq_field(f,"SK",sk,6682);
        if(pqc_polarlac_encaps_with_rng(ct,2970,ss,64,pk,2522,triq_random,&algorithm))return -1;
        triq_field(f,"CT",ct,2970);triq_field(f,"SS",ss,64);
        if(pqc_polarlac_decaps_checked(got,64,ct,2970,sk,6682)||memcmp(got,ss,64))return -1;
        fputc('\n',f);
    }
    return ferror(f)?-1:0;
}
int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--emit"))return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;if(pqc_test_sha256_selftest())return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;char digest[65];int rc=generate(f);
    if(!rc)rc=pqc_test_kat_digest(f,0,digest);
    if(!rc&&strcmp(digest,"c040e8b4b6a5ef74e4b10fcb86b75cb4b6d863b5d3934e63e304d032a6c5a87f")){fprintf(stderr,"POLARLAC corrected KAT mismatch %s\n",digest);rc=-1;}
    if(fclose(f))rc=-1;
    if(!rc)puts("POLARLAC-512-Star-fixed: ten complete independent corrected KAT records match");
    return rc!=0;
}
