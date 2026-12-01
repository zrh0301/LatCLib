#include "../../alg/ngcc_weaver/internal.h"
#include <stdio.h>
#include <string.h>
enum{HASH,INIT,BYTES,ENCODE,DECODE,KINDS};static unsigned calls[KINDS],kind,at,armed,exhaust;
static int hit(unsigned k){if(!armed)return 0;return ++calls[k]==at&&k==kind;}
int __real_sm3hash(int,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_sm3hash(int d,const unsigned char*in,unsigned long long n,unsigned char*out)
{return hit(HASH)?-1:__real_sm3hash(d,in,n,out);}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof*,const uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof*s,const uint8_t*in,size_t n)
{return hit(INIT)?-1:__real_pqc_ngcc_xof_init(s,in,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof*,uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof*s,uint8_t*out,size_t n)
{if((exhaust==1&&n==168)||(exhaust==2&&n==96)){memset(out,255,n);return 0;}return hit(BYTES)?-1:__real_pqc_ngcc_xof_bytes(s,out,n);}
int __real_pqc_bch_t2_encode(uint8_t*,const uint8_t*,size_t,unsigned);
int __wrap_pqc_bch_t2_encode(uint8_t*out,const uint8_t*in,size_t n,unsigned m)
{return hit(ENCODE)?-1:__real_pqc_bch_t2_encode(out,in,n,m);}
int __real_pqc_bch_t2_decode(uint8_t*,const uint8_t*,size_t,unsigned);
int __wrap_pqc_bch_t2_decode(uint8_t*out,const uint8_t*in,size_t n,unsigned m)
{return hit(DECODE)?-1:__real_pqc_bch_t2_decode(out,in,n,m);}
static int random_bytes(void*c,uint8_t*out,size_t n){(void)c;memset(out,0x5a,n);return 0;}
static int zero(const uint8_t*p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static uint8_t pk[752],sk[1776],ct[816],ss[16],opk[752],osk[1776],oct[816],oss[16];
static int run(unsigned op)
{
    memset(opk,0xa5,752);memset(osk,0xa5,1776);memset(oct,0xa5,816);memset(oss,0xa5,16);
    return op==0?pqc_weaver_keypair_with_rng(opk,752,osk,1776,random_bytes,NULL):
           op==1?pqc_weaver_encaps_with_rng(oct,816,oss,16,pk,752,random_bytes,NULL):pqc_weaver_decaps_checked(oss,16,ct,816,sk,1776);
}
static int clean(unsigned op){return op==0?zero(opk,752)&&zero(osk,1776):op==1?zero(oct,816)&&zero(oss,16):zero(oss,16);}
int main(void)
{
    unsigned tested=0;
    if(pqc_weaver_keypair_with_rng(pk,752,sk,1776,random_bytes,NULL)||pqc_weaver_encaps_with_rng(ct,816,ss,16,pk,752,random_bytes,NULL))return 1;
    for(unsigned op=0;op<3;++op){
        unsigned totals[KINDS];armed=1;at=0;memset(calls,0,sizeof(calls));if(run(op))return 1;memcpy(totals,calls,sizeof(totals));
        for(kind=0;kind<KINDS;++kind)for(at=1;at<=totals[kind];++at){
            memset(calls,0,sizeof(calls));if(run(op)!=-1||!clean(op)){fprintf(stderr,"Weaver failure op%u kind%u call%u\n",op,kind,at);return 1;}++tested;
        }
    }
    armed=0;exhaust=1;for(unsigned op=0;op<3;++op)if(run(op)!=-1||!clean(op))return 1;
    exhaust=2;for(unsigned op=1;op<3;++op)if(run(op)!=-1||!clean(op))return 1;
    printf("Weaver-fixed:%u individual primitive failures plus3 matrix/2 lift exhaustion cases propagate and clear outputs\n",tested);return 0;
}
