#include "../../alg/ngcc_scabbard/internal.h"
#include <stdio.h>
#include <string.h>
enum{INIT,BYTES,MUL,KINDS};static unsigned calls[KINDS],kind,at,armed;
static int hit(unsigned k){if(!armed)return 0;return ++calls[k]==at&&k==kind;}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof*,const uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof *s,const uint8_t *in,size_t n)
{return hit(INIT)?-1:__real_pqc_ngcc_xof_init(s,in,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof*,uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof *s,uint8_t *out,size_t n)
{return hit(BYTES)?-1:__real_pqc_ngcc_xof_bytes(s,out,n);}
int __real_pqc_poly64_mul_negacyclic_pow2(uint16_t*,const uint16_t*,const uint16_t*,unsigned,uint16_t*,size_t);
int __wrap_pqc_poly64_mul_negacyclic_pow2(uint16_t *o,const uint16_t *a,const uint16_t *b,unsigned q,uint16_t *w,size_t n)
{return hit(MUL)?-1:__real_pqc_poly64_mul_negacyclic_pow2(o,a,b,q,w,n);}
static int random_bytes(void *c,uint8_t *o,size_t n){(void)c;memset(o,0x5a,n);return 0;}
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static uint8_t pk[736],sk[1056],ct[760],ss[16],opk[736],osk[1056],oct[760],oss[16];
static int run(unsigned op)
{
    memset(opk,0xa5,sizeof(opk));memset(osk,0xa5,sizeof(osk));memset(oct,0xa5,sizeof(oct));memset(oss,0xa5,sizeof(oss));
    return op==0?pqc_scabbard_keypair_with_rng(opk,736,osk,1056,random_bytes,NULL):
           op==1?pqc_scabbard_encaps_with_rng(oct,760,oss,16,pk,736,random_bytes,NULL):
                 pqc_scabbard_decaps_checked(oss,16,ct,760,sk,1056);
}
int main(void)
{
    unsigned tested=0;
    if(pqc_scabbard_keypair_with_rng(pk,736,sk,1056,random_bytes,NULL)||
       pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,736,random_bytes,NULL))return 1;
    for(unsigned op=0;op<3;++op){
        unsigned totals[KINDS];armed=1;at=0;memset(calls,0,sizeof(calls));if(run(op))return 1;memcpy(totals,calls,sizeof(totals));
        for(kind=0;kind<KINDS;++kind)for(at=1;at<=totals[kind];++at){
            memset(calls,0,sizeof(calls));
            if(run(op)!=-1||(op==0&&(!zero(opk,736)||!zero(osk,1056)))||
               (op==1&&(!zero(oct,760)||!zero(oss,16)))||(op==2&&!zero(oss,16))){
                fprintf(stderr,"Scabbard fault op%u kind%u call%u\n",op,kind,at);return 1;
            }
            ++tested;
        }
    }
    printf("Scabbard: %u independently injected hash/multiplication calls propagated and outputs cleared\n",tested);return 0;
}
