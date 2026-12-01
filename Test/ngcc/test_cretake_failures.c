#include "test_cretake_common.h"
#include "../../src/ngcc/plac512star/pke.h"
#include "ngcc/xof.h"
enum{HASH,INIT,BYTES,KINDS};static unsigned calls[KINDS],armed,kind,fail_at,fft_calls,force_reject;
static int hit(unsigned k){if(!armed)return 0;++calls[k];return kind==k&&calls[k]==fail_at;}
int __real_pseudohash(int,const unsigned char*,unsigned long long,unsigned char*);
int __wrap_pseudohash(int n,const unsigned char *m,unsigned long long mn,unsigned char *o)
{return hit(HASH)?-1:__real_pseudohash(n,m,mn,o);}
int __real_pqc_ngcc_xof_init(pqc_ngcc_xof*,const uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_init(pqc_ngcc_xof *x,const uint8_t *m,size_t n)
{return hit(INIT)?-1:__real_pqc_ngcc_xof_init(x,m,n);}
int __real_pqc_ngcc_xof_bytes(pqc_ngcc_xof*,uint8_t*,size_t);
int __wrap_pqc_ngcc_xof_bytes(pqc_ngcc_xof *x,uint8_t *out,size_t n)
{return hit(BYTES)?-1:__real_pqc_ngcc_xof_bytes(x,out,n);}
int __real_pqc_plac_fft_within_bound_int16(const int16_t*,int32_t);
int __wrap_pqc_plac_fft_within_bound_int16(const int16_t *p,int32_t b)
{++fft_calls;return force_reject?0:__real_pqc_plac_fft_within_bound_int16(p,b);}
static int fixed(void *ctx,uint8_t *out,size_t n){(void)ctx;memset(out,0x79,n);return 0;}
static int phase(fixture *f,unsigned phase,uint8_t *out,uint8_t *key,size_t *on,size_t *kn)
{return pqc_cretake_step_with_rng(phase==1?f->b:f->a,f->d->session_bytes,phase==0?NULL:phase==1?f->m1:f->m2,phase==0?0:phase==1?5492:5428,out,5492,on,key,128,kn,fixed,NULL);}
static int prepare(fixture *f,unsigned op)
{
    if(restart(f))return -1;
    size_t on,kn;
    if(op>=2&&phase(f,0,f->m1,f->ka,&on,&kn)<0)return -1;
    if(op>=3&&phase(f,1,f->m2,f->kb,&on,&kn)<0)return -1;
    return 0;
}
int main(void)
{
    (void)flight;fixture f;CHECK(!setup(&f));unsigned tested=0;
    for(unsigned op=0;op<4;++op)for(unsigned k=0;k<KINDS;++k){
        unsigned total=0;
        for(unsigned trial=0;trial<4;++trial){
            armed=0;CHECK(!prepare(&f,op));uint8_t pk[2522],sk[6682],out[5492],key[128];size_t on=9,kn=9;
            memset(pk,0xa5,sizeof pk);memset(sk,0xa5,sizeof sk);memset(out,0xa5,sizeof out);memset(key,0xa5,sizeof key);
            memset(calls,0,sizeof calls);kind=k;fail_at=trial==0?0:trial==1?1:trial==2?(total+1)/2:total;
            if(trial&&total==0)continue;
            armed=1;int rc=op?phase(&f,op-1,out,key,&on,&kn):pqc_cretake_keypair_with_rng(pk,2522,sk,6682,fixed,NULL);armed=0;
            if(!trial){CHECK(rc>=0);total=calls[k];}
            else{CHECK(rc<0&&calls[k]==fail_at&&all(pk,sizeof pk,0xa5)&&all(sk,sizeof sk,0xa5)&&all(out,sizeof out,0xa5)&&all(key,sizeof key,0xa5));
                if(op)CHECK(!on&&!kn&&all(op==2?f.b:f.a,f.d->session_bytes,0));
                ++tested;}
        }
    }
    polarlac_polyvec a,b;uint8_t seed[64]={0},next;fft_calls=0;force_reject=0;
    CHECK(!pqc_plac_sample_screened_pair(&a,&b,seed,&next)&&fft_calls==256);
    fft_calls=0;force_reject=1;
    CHECK(pqc_plac_sample_screened_pair(&a,&b,seed,&next)<0&&fft_calls==256&&all(&a,sizeof a,0)&&all(&b,sizeof b,0));
    CHECK(!restart(&f));uint8_t out[5492],key[128];size_t on=9,kn=9;
    memset(out,0xa5,sizeof out);memset(key,0xa5,sizeof key);fft_calls=0;
    CHECK(phase(&f,0,out,key,&on,&kn)<0&&fft_calls==256&&!on&&!kn&&all(out,sizeof out,0xa5)&&all(key,sizeof key,0xa5)&&all(f.a,f.d->session_bytes,0));force_reject=0;
    cleanup(&f);printf("CreTAKE: %u first/middle/last hash/XOF failures, 256-candidate fixed work and forced exhaustion passed\n",tested);return 0;
}
