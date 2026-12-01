#include "../../alg/ngcc_rudraksh/internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static unsigned calls[2],mode,target,exhaust;
static uint32_t state;
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long bits,const unsigned char *in,unsigned long long n,unsigned char *out)
{
    ++calls[0];
    if(mode==1&&calls[0]==target)return -1;
    if(exhaust&&n==152&&bits==6144){memset(out,0xff,768);return 0;}
    return __real_pseudoXOF(bits,in,n,out);
}
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{
    (void)ctx;++calls[1];if(mode==2&&calls[1]==target)return -1;
    for(size_t i=0;i<n;++i){state=state*1664525u+1013904223u;out[i]=(uint8_t)(state>>24);}return 0;
}
static void reset(void){memset(calls,0,sizeof(calls));mode=target=exhaust=0;state=37;}
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static uint8_t pk[880],sk[1776],ct[912],ss[16],opk[880],osk[1776],oct[912],oss[16];
static int operation(unsigned op)
{
    memset(opk,0xa5,sizeof(opk));memset(osk,0xa5,sizeof(osk));memset(oct,0xa5,sizeof(oct));memset(oss,0xa5,sizeof(oss));
    if(op==0)return pqc_rudraksh_keypair_with_rng(opk,880,osk,1776,random_bytes,NULL);
    if(op==1)return pqc_rudraksh_encaps_with_rng(oct,912,oss,16,pk,880,random_bytes,NULL);
    return pqc_rudraksh_decaps_checked(oss,16,ct,912,sk,1776);
}
static int cleared(unsigned op){return op==0?zero(opk,880)&&zero(osk,1776):op==1?zero(oct,912)&&zero(oss,16):zero(oss,16);}
#define CHECK(c) do{if(!(c)){fprintf(stderr,"Rudraksh fault line %d mode %u point %u\n",__LINE__,mode,target);return 1;}}while(0)
int main(void)
{
    reset();CHECK(!pqc_rudraksh_keypair_with_rng(pk,880,sk,1776,random_bytes,NULL));
    CHECK(!pqc_rudraksh_encaps_with_rng(ct,912,ss,16,pk,880,random_bytes,NULL));
    unsigned verified=0;
    for(unsigned op=0;op<3;++op){
        unsigned baseline[2];reset();CHECK(!operation(op));memcpy(baseline,calls,sizeof(baseline));
        for(unsigned m=1;m<=2;++m)for(unsigned point=1;point<=baseline[m-1];++point){
            reset();mode=m;target=point;CHECK(operation(op)==-1&&cleared(op));++verified;
        }
        reset();exhaust=1;CHECK(operation(op)==-1&&cleared(op)&&calls[0]>=256);
    }
    printf("Rudraksh: %u primitive/RNG failures and three bounded matrix exhaustion cases passed\n",verified);return 0;
}
