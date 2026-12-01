#include "test_polarlac_common.h"
#include "ngcc/xof.h"
enum{INIT,BYTES,KINDS};static unsigned calls[KINDS],armed,kind,at,fft_calls,force_reject,system_failure;
static int hit(unsigned k){if(!armed)return 0;++calls[k];return kind==k&&calls[k]==at;}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof*,const uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof *s,const uint8_t *in,size_t n){return hit(INIT)?-1:__real_pqc_ngcc_xof_init(s,in,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof*,uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof *s,uint8_t *out,size_t n){if(hit(BYTES)){memset(out,0x3c,n);return -1;}return __real_pqc_ngcc_xof_bytes(s,out,n);}
int __real_pqc_plac_fft_within_bound_int16(const int16_t*,int32_t);
int __wrap_pqc_plac_fft_within_bound_int16(const int16_t *a,int32_t b){++fft_calls;return force_reject?0:__real_pqc_plac_fft_within_bound_int16(a,b);}
int __real_pqc_randombytes(uint8_t*,size_t,pqc_rng_func,void*);
int __wrap_pqc_randombytes(uint8_t *out,size_t n,pqc_rng_func cb,void *ctx){if(system_failure&&!cb){memset(out,0x6c,n);return -1;}return __real_pqc_randombytes(out,n,cb,ctx);}
static uint8_t pk[2522],sk[6682],ct[2970],ss[64],opk[2524],osk[6684],oct[2972],oss[66];
static int run(unsigned op){random_state r={37,0,0};memset(opk,0xa5,sizeof opk);memset(osk,0xa5,sizeof osk);memset(oct,0xa5,sizeof oct);memset(oss,0xa5,sizeof oss);
    return op==0?pqc_polarlac_keypair_with_rng(opk,2522,osk,6682,test_random,&r):op==1?pqc_polarlac_encaps_with_rng(oct,2970,oss,64,pk,2522,test_random,&r):pqc_polarlac_decaps_checked(oss,64,ct,2970,sk,6682);}
static int cleared(unsigned op){return (op!=0||(filled(opk,2522,0)&&filled(osk,6682,0)))&&(op!=1||filled(oct,2970,0))&&(op==0||filled(oss,64,0))&&filled(opk+2522,2,0xa5)&&filled(osk+6682,2,0xa5)&&filled(oct+2970,2,0xa5)&&filled(oss+64,2,0xa5);}
int main(void){random_state r={37,0,0};unsigned tested=0;
    CHECK(!pqc_polarlac_keypair_with_rng(pk,2522,sk,6682,test_random,&r));CHECK(!pqc_polarlac_encaps_with_rng(ct,2970,ss,64,pk,2522,test_random,&r));
    for(unsigned op=0;op<3;++op){unsigned totals[KINDS];armed=1;at=0;memset(calls,0,sizeof calls);fft_calls=0;CHECK(!run(op)&&fft_calls==256);memcpy(totals,calls,sizeof totals);
        for(kind=0;kind<KINDS;++kind)for(unsigned pick=0;pick<3;++pick){at=pick==0?1:pick==1?(totals[kind]+1)/2:totals[kind];CHECK(at);memset(calls,0,sizeof calls);
            CHECK(run(op)==-1&&calls[kind]==at&&cleared(op));++tested;}
        armed=0;force_reject=1;fft_calls=0;CHECK(run(op)==-1&&fft_calls==256&&cleared(op));force_reject=0;
    }
    const pqc_kem *d=pqc_ngcc_polarlac_algorithm();system_failure=1;
    memset(opk,0xa5,sizeof opk);memset(osk,0xa5,sizeof osk);CHECK(d->keypair(opk,osk)==-1&&cleared(0));
    memset(oct,0xa5,sizeof oct);memset(oss,0xa5,sizeof oss);CHECK(d->encaps(oct,oss,pk)==-1&&cleared(1));
    printf("POLARLAC: %u first/middle/last XOF failures, 3 fixed-256 sampler exhaustions and public entropy failures cleared outputs\n",tested);return 0;
}
