#include "../../alg/ngcc_dkem/internal.h"
#include <stdio.h>
#include <string.h>
enum{HASH,INIT,BYTES,MUL,KINDS};static unsigned calls[KINDS],kind,at,armed,exhaust;
static int hit(unsigned k){if(!armed)return 0;return ++calls[k]==at&&k==kind;}
int __real_sm3hash(int,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_sm3hash(int d,const unsigned char *in,unsigned long long n,unsigned char*out)
{return hit(HASH)?-1:__real_sm3hash(d,in,n,out);}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof*,const uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof*s,const uint8_t*in,size_t n)
{return hit(INIT)?-1:__real_pqc_ngcc_xof_init(s,in,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof*,uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof*s,uint8_t*out,size_t n)
{if(exhaust&&n==168){memset(out,255,n);return 0;}return hit(BYTES)?-1:__real_pqc_ngcc_xof_bytes(s,out,n);}
int __real_pqc_ntt256_interleaved_mont_mul(int16_t*,const int16_t*,const int16_t*);
int __wrap_pqc_ntt256_interleaved_mont_mul(int16_t*out,const int16_t*a,const int16_t*b)
{return hit(MUL)?-1:__real_pqc_ntt256_interleaved_mont_mul(out,a,b);}
static int random_bytes(void*c,uint8_t*out,size_t n){(void)c;memset(out,0x5a,n);return 0;}
static int zero(const uint8_t*p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static uint8_t pk[800],sk[1600],ct[800],ss[32],opk[800],osk[1600],oct[800],oss[32];
static int run(unsigned op)
{
    memset(opk,0xa5,800);memset(osk,0xa5,1600);memset(oct,0xa5,800);memset(oss,0xa5,32);
    return op==0?pqc_dkem_keypair_with_rng(opk,800,osk,1600,random_bytes,NULL):
           op==1?pqc_dkem_encaps_with_rng(oct,800,oss,32,pk,800,random_bytes,NULL):pqc_dkem_decaps_checked(oss,32,ct,800,sk,1600);
}
static int clean(unsigned op)
{return op==0?zero(opk,800)&&zero(osk,1600):op==1?zero(oct,800)&&zero(oss,32):zero(oss,32);}
int main(void)
{
    unsigned tested=0;
    if(pqc_dkem_keypair_with_rng(pk,800,sk,1600,random_bytes,NULL)||pqc_dkem_encaps_with_rng(ct,800,ss,32,pk,800,random_bytes,NULL))return 1;
    for(unsigned op=0;op<3;++op){
        unsigned totals[KINDS];armed=1;at=0;memset(calls,0,sizeof(calls));if(run(op))return 1;memcpy(totals,calls,sizeof(totals));
        for(kind=0;kind<KINDS;++kind)for(at=1;at<=totals[kind];++at){
            memset(calls,0,sizeof(calls));if(run(op)!=-1||!clean(op)){fprintf(stderr,"DKEM failure op%u kind%u call%u\n",op,kind,at);return 1;}++tested;
        }
    }
    armed=0;exhaust=1;
    for(unsigned op=0;op<3;++op)if(run(op)!=-1||!clean(op))return 1;
    printf("DKEM: %u independent hash/XOF/NTT failures plus3 bounded public-matrix exhaustion cases pass\n",tested);return 0;
}
