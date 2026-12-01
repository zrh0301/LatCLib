#include "../../alg/ngcc_nev/internal.h"
#include "ngcc/auxfunc.h"
#include "poly/ring1409.h"
#include <stdio.h>
#include <string.h>
static unsigned calls[3],target,mode,force_inverse,inverse_calls;
static uint32_t state;
int __real_sm3hash(int,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_sm3hash(int bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{return (++calls[0]==target&&mode==1)?-1:__real_sm3hash(bits,in,n,out);}
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{return (++calls[1]==target&&mode==2)?-1:__real_pseudoXOF(bits,in,n,out);}
int __real_pqc_q1409_mont2_inverse(pqc_q1409_poly *,const pqc_q1409_poly *);
int __wrap_pqc_q1409_mont2_inverse(pqc_q1409_poly *r,const pqc_q1409_poly *a)
{++inverse_calls;return force_inverse?0:__real_pqc_q1409_mont2_inverse(r,a);}
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{
    (void)ctx;
    for(size_t i=0;i<n;++i){state=state*1664525u+1013904223u;out[i]=(uint8_t)(state>>24);}
    return (++calls[2]==target&&mode==3)?-1:0;
}
static void reset(void){memset(calls,0,sizeof(calls));mode=target=force_inverse=inverse_calls=0;state=37;}
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static uint8_t pk[672],sk[1360],ct[672],ss[16],opk[672],osk[1360],oct[672],oss[16];
static int operation(unsigned op)
{
    memset(opk,0xa5,sizeof(opk));memset(osk,0xa5,sizeof(osk));memset(oct,0xa5,sizeof(oct));memset(oss,0xa5,sizeof(oss));
    if(op==0)return pqc_nev_kem_keypair_with_rng(opk,672,osk,1360,random_bytes,NULL);
    if(op==1)return pqc_nev_kem_encaps_with_rng(oct,672,oss,16,pk,672,random_bytes,NULL);
    return pqc_nev_kem_decaps_checked(oss,16,ct,672,sk,1360);
}
static int cleared(unsigned op){return op==0?zero(opk,672)&&zero(osk,1360):op==1?zero(oct,672)&&zero(oss,16):zero(oss,16);}
#define CHECK(c) do{if(!(c)){fprintf(stderr,"NEV fault line %d mode %u point %u\n",__LINE__,mode,target);return 1;}}while(0)
int main(void)
{
    reset();CHECK(!pqc_nev_kem_keypair_with_rng(pk,672,sk,1360,random_bytes,NULL));
    CHECK(!pqc_nev_kem_encaps_with_rng(ct,672,ss,16,pk,672,random_bytes,NULL));
    unsigned verified=0;
    for(unsigned op=0;op<3;++op){
        unsigned baseline[3];reset();CHECK(!operation(op));memcpy(baseline,calls,sizeof(baseline));
        for(unsigned m=1;m<=3;++m)for(unsigned point=1;point<=baseline[m-1];++point){
            reset();mode=m;target=point;CHECK(operation(op)==-1&&cleared(op));++verified;
        }
    }
    reset();force_inverse=1;
    CHECK(operation(0)==-1&&inverse_calls==256&&cleared(0));
    printf("NEV KEM: %u primitive/RNG failures and bounded 256 nonce exhaustion PASS\n",verified);
    return 0;
}
