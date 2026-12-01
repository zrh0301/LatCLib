#include "../../alg/ngcc_triq_kex/internal.h"
#include "test_triq_common.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
static int generate(FILE *f)
{
    uint8_t nonce[64],seed[64],pka[2054],pkb[2054],ska[2134],skb[2134],sta[8258],stb[8220],m1[6148],m2[8180],ka[16],kb[16];
    DRNG_ctx seeds,algorithm;pqc_ngcc_rng rng;
    for(unsigned i=0;i<64;i+=4)memcpy(nonce+i,"seed",4);
    if(init_random_number(&seeds,nonce,64))return -1;
    for(unsigned i=0;i<10;++i) {
        if(get_random_number(&seeds,seed,512)||init_random_number(&algorithm,seed,64)||pqc_ngcc_rng_init(&rng,triq_random,&algorithm))return -1;
        fprintf(f,"Count = %u\n",i);triq_field(f,"Seed",seed,64);fputs("Pass_Num = 2\n",f);
        if(pqc_triq_kex_keypair_with_rng(pka,2054,ska,2134,triq_random,&algorithm))return -1;
        triq_field(f,"PKa",pka,2054);triq_field(f,"SKa",ska,2134);triq_field(f,"Init_Sta",NULL,0);
        if(pqc_triq_kex_keypair_with_rng(pkb,2054,skb,2134,triq_random,&algorithm))return -1;
        triq_field(f,"PKb",pkb,2054);triq_field(f,"SKb",skb,2134);triq_field(f,"Init_Stb",NULL,0);
        if(pqc_triq_kex_pass1(m1,sta,ska,pkb,&rng))return -1;
        triq_field(f,"Pass1_Sta",sta,8258);triq_field(f,"M1",m1,6148);
        if(pqc_triq_kex_pass2(m2,stb,skb,pka,m1,&rng))return -1;
        triq_field(f,"Pass2_Stb",stb,8220);triq_field(f,"M2",m2,8180);
        if(pqc_triq_kex_derive_a(ka,ska,pkb,m2,sta)||pqc_triq_kex_derive_b(kb,skb,pka,m1,stb)||memcmp(ka,kb,16))return -1;
        triq_field(f,"SS",ka,16);fputc('\n',f);pqc_ngcc_rng_clear(&rng);
    }
    return ferror(f)?-1:0;
}
int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--emit"))return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;if(pqc_test_sha256_selftest())return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;char digest[65];int rc=generate(f);
    if(!rc)rc=pqc_test_kat_digest(f,0,digest);
    if(!rc&&strcmp(digest,"89a91fe3481b7b990a974ff84c4236e19334eb47df52f0a76f903339862a2f5a")){fprintf(stderr,"TriQ-KEX digest %s\n",digest);rc=-1;}
    if(fclose(f))rc=-1;
    if(!rc)puts("TriQ-KEX-128: all 10 full strict KAT records match pinned upstream digest");
    return rc!=0;
}
