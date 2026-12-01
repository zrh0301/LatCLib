/* Independent specification baseline; not the submitted broken-wrapper KAT. */
#include "test_afs_kex_common.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
static void hex(FILE *f,const char *name,const uint8_t *p,size_t n)
{fprintf(f,"%s = ",name);for(size_t i=0;i<n;i++)fprintf(f,"%02X",p[i]);fputc('\n',f);}
static int generate(FILE *out)
{
    uint8_t nonce[64],seed[64];DRNG_ctx seeds;afs_fixture f;
    for(unsigned i=0;i<64;i++)nonce[i]=(uint8_t)"seed"[i%4];
    if(init_random_number(&seeds,nonce,64))return -1;
    for(unsigned i=0;i<10;i++){
        if(get_random_number(&seeds,seed,512)||afs_setup(&f,seed))return -1;
        for(unsigned j=0;j<5;j++)if(afs_flight(&f,j)){afs_free(&f);return -1;}
        if(memcmp(f.ka,f.kb,16)||f.ca_calls!=2||!afs_all(f.a,pqc_ngcc_afs_kex_algorithm()->session_bytes,0)||
           !afs_all(f.b,pqc_ngcc_afs_kex_algorithm()->session_bytes,0)){afs_free(&f);return -1;}
        fprintf(out,"Count = %u\n",i);hex(out,"Seed",seed,64);
        hex(out,"PKa",f.pka,784);hex(out,"SKa",f.ska,1585);hex(out,"PKb",f.pkb,784);hex(out,"SKb",f.skb,1585);
        hex(out,"M1",f.m1,784);hex(out,"M2",f.m2,1552);hex(out,"M3",f.m3,800);hex(out,"M4",f.m4,32);hex(out,"SS",f.ka,16);
        afs_free(&f);
    }
    return ferror(out)?-1:0;
}
int main(int argc,char **argv)
{
    if(argc==2&&!strcmp(argv[1],"--emit"))return generate(stdout)!=0;
    (void)pqc_test_normalize_crlf;
    if(pqc_test_sha256_selftest())return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;char digest[65];int rc=generate(f);
    if(!rc)rc=pqc_test_kat_digest(f,0,digest);
    if(!rc&&strcmp(digest,"0fd3718fc569d4bdffe0d88a8db6f9e9c92a97d84fc7b60b84e7f6ab9fa744d2")){
        fprintf(stderr,"AFS normative baseline mismatch %s\n",digest);rc=-1;
    }
    if(fclose(f))rc=-1;
    if(!rc)puts("AFS-C128: 10 normative four-message records match independent upstream-primitives baseline");
    return rc!=0;
}
