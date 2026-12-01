#include "../../alg/ngcc_cretake/internal.h"
#include "test_triq_common.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
static int generate(FILE *f)
{
    uint8_t nonce[64],seed[64],pka[2522],pkb[2522],ska[6682],skb[6682],sta[3098],stb[128],m1[5492],m2[5428],ka[128];
    DRNG_ctx seeds,algorithm;pqc_ngcc_rng rng;
    for(unsigned i=0;i<64;i+=4)memcpy(nonce+i,"seed",4);
    if(init_random_number(&seeds,nonce,64))return -1;
    for(unsigned i=0;i<10;++i){
        if(get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64)||pqc_ngcc_rng_init(&rng,triq_random,&algorithm))return -1;
        fprintf(f,"Count = %u\n",i);triq_field(f,"Seed",seed,64);fputs("Pass_Num = 2\n",f);
        if(pqc_cretake_keypair_with_rng(pka,2522,ska,6682,triq_random,&algorithm))return -1;
        triq_field(f,"PKa",pka,2522);triq_field(f,"SKa",ska,6682);triq_field(f,"Init_Sta",NULL,0);
        if(pqc_cretake_keypair_with_rng(pkb,2522,skb,6682,triq_random,&algorithm))return -1;
        triq_field(f,"PKb",pkb,2522);triq_field(f,"SKb",skb,6682);triq_field(f,"Init_Stb",NULL,0);
        if(pqc_cretake_pass1(m1,sta,ska,pkb,&rng))return -1;
        triq_field(f,"Pass1_Sta",sta,3098);triq_field(f,"M1",m1,5492);
        if(pqc_cretake_pass2(m2,stb,skb,pka,m1,&rng))return -1;
        triq_field(f,"Pass2_Stb",stb,128);triq_field(f,"M2",m2,5428);
        if(pqc_cretake_derive(ka,ska,pkb,m2,sta)||memcmp(ka,stb,128))return -1;
        triq_field(f,"SS",ka,128);fputc('\n',f);pqc_ngcc_rng_clear(&rng);
    }
    return ferror(f)?-1:0;
}
int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--emit"))return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;if(pqc_test_sha256_selftest())return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;char digest[65];int rc=generate(f);
    if(!rc)rc=pqc_test_kat_digest(f,0,digest);
    if(!rc&&strcmp(digest,"a89958a2aa74669a88f1a317b54293783219abd09dcf880e52c76201a04c6f20")){fprintf(stderr,"CreTAKE corrected v2 digest %s\n",digest);rc=-1;}
    if(fclose(f))rc=-1;
    if(!rc)puts("CreTAKE-K2K-PLAC512Star: 10 full corrected specification baseline records match");
    return rc!=0;
}
