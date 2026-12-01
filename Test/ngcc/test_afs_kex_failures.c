#include "test_afs_kex_common.h"
static unsigned armed,calls,fail_at;
static int trip(void){return armed&&++calls==fail_at;}
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long n,const unsigned char *p,unsigned long long b,unsigned char *out)
{return trip()?-1:__real_pseudoXOF(n,p,b,out);}
int __real_sm3hash(int,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_sm3hash(int n,const unsigned char *p,unsigned long long b,unsigned char *out)
{return trip()?-1:__real_sm3hash(n,p,b,out);}
void *__real_malloc(size_t n);void *__wrap_malloc(size_t n){return trip()?NULL:__real_malloc(n);}
int __real_pqc_randombytes(uint8_t *,size_t,pqc_rng_func,void *);
int __wrap_pqc_randombytes(uint8_t *p,size_t n,pqc_rng_func f,void *ctx)
{
    if(trip())return -1;
    /* Fixed successful OS seed makes every nth-fault trajectory reproducible;
     * production OS randomness is separately exercised by contracts. */
    if(armed&&!f){memset(p,0x79,n);return 0;}
    return __real_pqc_randombytes(p,n,f,ctx);
}
int __real_init_random_number(DRNG_ctx *,const unsigned char *,unsigned long long);
int __wrap_init_random_number(DRNG_ctx *s,const unsigned char *p,unsigned long long n)
{return trip()?-1:__real_init_random_number(s,p,n);}
int __real_get_random_number(DRNG_ctx *,unsigned char *,unsigned long long);
int __wrap_get_random_number(DRNG_ctx *s,unsigned char *p,unsigned long long n)
{return trip()?-1:__real_get_random_number(s,p,n);}
int main(void)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();uint8_t seed[64]={7};unsigned covered=0;
    for(unsigned op=0;op<6;op++){
        unsigned total=0;
        for(unsigned nth=0;nth<=total;nth++){
            afs_fixture f;if(afs_setup(&f,seed))return 1;
            unsigned phase=op?op-1:0;
            for(unsigned j=0;op&&j<phase;j++)if(afs_flight(&f,j))return 1;
            uint8_t pk[784],sk[1585],msg[1552],key[16],id[16];
            memset(pk,0xa5,sizeof(pk));memset(sk,0xa5,sizeof(sk));memset(msg,0xa5,sizeof(msg));
            memset(key,0xa5,sizeof(key));memset(id,0xa5,sizeof(id));
            size_t on=9,kn=9,in=9;void *state=phase%2?f.b:f.a;
            const uint8_t *input=phase==0?NULL:phase==1?f.m1:phase==2?f.m2:phase==3?f.m3:f.m4;
            size_t len=phase?d->message_bytes[phase-1]:0;
            calls=0;fail_at=nth;armed=1;
            int rc=op?pqc_afs_step_with_rng(state,d->session_bytes,input,len,msg,sizeof(msg),&on,
                                             key,16,&kn,id,16,&in,NULL,NULL):d->keypair(pk,784,sk,1585);
            armed=0;
            if(!nth){if(rc<0){fprintf(stderr,"normal op%u failed\n",op);return 1;}total=calls;}
            else{
                if(rc>=0||!afs_all(pk,sizeof(pk),0xa5)||!afs_all(sk,sizeof(sk),0xa5)||
                   !afs_all(msg,sizeof(msg),0xa5)||!afs_all(key,16,0xa5)||!afs_all(id,16,0xa5)||
                   (op&&(on||kn||in||!afs_all(state,d->session_bytes,0)))){
                    fprintf(stderr,"fault escaped op%u point%u/%u rc%d\n",op,nth,total,rc);return 1;
                }
                covered++;
            }
            afs_free(&f);
        }
    }
    printf("AFS-C128: %u hash, allocation, system RNG, DRNG init/generate failures propagated atomically\n",covered);
    return 0;
}
