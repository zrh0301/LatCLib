#include "test_cretake_common.h"
static int fail_rng(void *ctx,uint8_t *out,size_t n)
{unsigned *left=ctx;if((*left)--==0){memset(out,0xee,n);return -1;}memset(out,0x35,n);return 0;}
int main(void)
{
    fixture f;CHECK(!setup(&f));CHECK(f.d->identity_bytes==0&&f.d->pass_count==2);
    CHECK(!restart(&f)&&!flight(&f,0)&&!flight(&f,1)&&!flight(&f,2)&&!memcmp(f.ka,f.kb,128));
    CHECK(all(f.a,f.d->session_bytes,0)&&all(f.b,f.d->session_bytes,0));
    size_t on=9,kn=9;uint8_t message[5492],key[128];memset(message,0xa5,sizeof message);memset(key,0xa5,sizeof key);
    CHECK(f.d->step(f.a,f.d->session_bytes,f.m2,5428,NULL,0,&on,key,128,&kn)==-1&&!on&&!kn&&all(key,128,0xa5));
    CHECK(f.d->session_init(f.a,f.d->session_bytes,0,f.sa,6682,f.pb,2522,(const uint8_t*)"x",1,NULL,0)==-1&&all(f.a,f.d->session_bytes,0));
    for(unsigned phase=0;phase<3;++phase)for(unsigned mode=0;mode<3;++mode){
        CHECK(!restart(&f));for(unsigned i=0;i<phase;++i)CHECK(!flight(&f,i));
        void *state=phase==1?f.b:f.a;const uint8_t *in=phase==0?NULL:phase==1?f.m1:f.m2;
        size_t n=phase==0?0:phase==1?5492:5428;
        if(phase==0){in=message;n=mode;}else n=mode==0?0:mode==1?n-1:n+1;
        memset(message,0xa5,sizeof message);memset(key,0xa5,sizeof key);on=kn=9;
        CHECK(f.d->step(state,f.d->session_bytes,in,n,message,sizeof message,&on,key,128,&kn)==-1&&!on&&!kn);
        CHECK(all(state,f.d->session_bytes,0)&&all(message,sizeof message,0xa5)&&all(key,128,0xa5));
    }
    CHECK(!restart(&f)&&!flight(&f,0)&&!flight(&f,1));f.m2[5427]^=1;
    CHECK(!flight(&f,2)&&memcmp(f.ka,f.kb,128)); /* implicit rejection, no validity bit */
    for(unsigned pattern=0;pattern<4;++pattern){
        CHECK(!restart(&f)&&!flight(&f,0));
        for(unsigned i=0;i<sizeof f.m2;++i)f.m2[i]=pattern==0?0:pattern==1?255:(uint8_t)(i*(pattern==2?19:71)+13);
        CHECK(!flight(&f,2)&&all(f.a,f.d->session_bytes,0));
    }
    for(unsigned phase=0;phase<3;++phase){
        CHECK(!restart(&f));for(unsigned i=0;i<phase;++i)CHECK(!flight(&f,i));
        memset(message,0xa5,sizeof message);memset(key,0xa5,sizeof key);on=kn=9;
        CHECK(f.d->step(phase==1?f.b:f.a,f.d->session_bytes,phase==0?NULL:phase==1?f.m1:f.m2,phase==0?0:phase==1?5492:5428,message,phase==0?5491:phase==1?5427:sizeof message,&on,key,phase==2?127:128,&kn)==-1);
        CHECK(!on&&!kn&&all(message,sizeof message,0xa5)&&all(key,sizeof key,0xa5));
    }
    uint8_t bad[2522];memcpy(bad,f.pb,sizeof bad);bad[2521]|=0x80;
    CHECK(f.d->session_init(f.a,f.d->session_bytes,0,f.sa,6682,bad,2522,NULL,0,NULL,0)==-1);
    uint8_t invalidsk[6682];memcpy(invalidsk,f.sa,sizeof invalidsk);invalidsk[0]=255;invalidsk[1]=127;
    CHECK(f.d->session_init(f.a,f.d->session_bytes,0,invalidsk,6682,f.pb,2522,NULL,0,NULL,0)==-1);
    for(unsigned fail=0;fail<2;++fail){uint8_t pk[2522],sk[6682];memset(pk,0xa5,sizeof pk);memset(sk,0xa5,sizeof sk);unsigned left=fail;
        CHECK(pqc_cretake_keypair_with_rng(pk,2522,sk,6682,fail_rng,&left)==-1&&all(pk,sizeof pk,0xa5)&&all(sk,sizeof sk,0xa5));}
    for(unsigned phase=0;phase<2;++phase)for(unsigned fail=0;fail<(phase?1u:2u);++fail){
        CHECK(!restart(&f));if(phase)CHECK(!flight(&f,0));unsigned left=fail;on=kn=9;
        memset(message,0xa5,sizeof message);memset(key,0xa5,sizeof key);void *state=phase?f.b:f.a;
        CHECK(pqc_cretake_step_with_rng(state,f.d->session_bytes,phase?f.m1:NULL,phase?5492:0,message,sizeof message,&on,key,128,&kn,fail_rng,&left)==-1);
        CHECK(!on&&!kn&&all(state,f.d->session_bytes,0)&&all(message,sizeof message,0xa5)&&all(key,128,0xa5));
    }
    uint8_t *shortstate=malloc(f.d->session_bytes+16);CHECK(shortstate);memset(shortstate,0xa5,f.d->session_bytes+16);
    CHECK(f.d->session_init(shortstate,f.d->session_bytes-1,0,f.sa,6682,f.pb,2522,NULL,0,NULL,0)==-1);
    CHECK(all(shortstate,f.d->session_bytes-1,0)&&all(shortstate+f.d->session_bytes-1,17,0xa5));free(shortstate);
    cleanup(&f);puts("CreTAKE: lengths, absent identities, canonical keys, terminal erasure, implicit rejection and RNG failure atomicity passed");return 0;
}
