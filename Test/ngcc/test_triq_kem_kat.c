#include "../../alg/ngcc_triq_kem/internal.h"
#include "test_triq_common.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
static int generate(FILE *f)
{
    uint8_t nonce[64],seed[64],pk[2054],sk[2102],ct[4086],ss[16],check[16];DRNG_ctx seeds,algorithm;
    for(unsigned i=0;i<64;i+=4)memcpy(nonce+i,"seed",4);
    if(init_random_number(&seeds,nonce,64))return -1;
    for(unsigned i=0;i<10;++i) {
        if(get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64))return -1;
        fprintf(f,"Count = %u\n",i);triq_field(f,"Seed",seed,64);
        if(pqc_triq_kem_keypair_with_rng(pk,2054,sk,2102,triq_random,&algorithm))return -1;
        triq_field(f,"PK",pk,2054);triq_field(f,"SK",sk,2102);
        if(pqc_triq_kem_encaps_with_rng(ct,4086,ss,16,pk,2054,triq_random,&algorithm)||pqc_triq_kem_decaps_checked(check,16,ct,4086,sk,2102)||memcmp(ss,check,16))return -1;
        triq_field(f,"CT",ct,4086);triq_field(f,"SS",ss,16);fputc('\n',f);
    }
    return ferror(f)?-1:0;
}
int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--emit"))return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;if(pqc_test_sha256_selftest())return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;char digest[65];int rc=generate(f);
    if(!rc)rc=pqc_test_kat_digest(f,0,digest);
    if(!rc&&strcmp(digest,"43132dc270bdd0ed99db4dd02f6d2a65f40182bb6f9472422061785567ee361c")){fprintf(stderr,"TriQ-KEM digest %s\n",digest);rc=-1;}
    if(fclose(f))rc=-1;
    if(!rc)puts("TriQ-KEM-128: all 10 full strict KAT records match pinned upstream digest");
    return rc!=0;
}
