#include "../../alg/ngcc_dtrulight/internal.h"
#include "../../alg/ngcc_dtrulight/reference/poly.h"
#include "../../alg/ngcc_dtrulight/reference/pack.h"
#include "../../alg/ngcc_dtrulight/reference/reduce.h"
#include "../../alg/ngcc_dtrulight/reference/coding.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"DTRU check line %d: %s\n",__LINE__,#x); return 1; } } while (0)
static uint32_t state=0x94578129;
static uint32_t word(void)
{ state^=state<<13; state^=state>>17; state^=state<<5; return state; }
static int random_bytes(void *ctx,uint8_t *out,size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int modq(int64_t a)
{ int r=(int)(a%769); return r<0?r+769:r; }
static int all(const uint8_t *p,size_t n,uint8_t value)
{ for(size_t i=0;i<n;++i) if(p[i]!=value) return 0; return 1; }
static int kernels(void)
{
    /* Montgomery oracle: Euclidean inverse of R=65536 is 9 modulo769. */
    CHECK((65536LL*9)%769==1);
    for(unsigned i=0;i<200000;++i) {
        int32_t a=(int32_t)(word()%50397185U)-25198592;
        CHECK(modq(montgomery_reduce(a))==modq((int64_t)a*9));
    }
    poly a,b,got,fa,fb;
    int64_t oracle[512];
    for(unsigned trial=0;trial<4;++trial) {
        memset(oracle,0,sizeof(oracle));
        for(size_t i=0;i<512;++i) {
            a.coeffs[i]=(int16_t)(word()%769);
            b.coeffs[i]=(int16_t)(word()%769);
        }
        for(size_t i=0;i<512;++i) for(size_t j=0;j<512;++j) {
            size_t k=i+j;
            oracle[k&511]+=(k<512?1:-1)*(int64_t)a.coeffs[i]*b.coeffs[j];
        }
        fa=a; fb=b; poly_ntt(&fa); poly_ntt(&fb);
        poly_basemul(&got,&fa,&fb); poly_invntt(&got);
        for(size_t i=0;i<512;++i) CHECK(modq(got.coeffs[i])==modq(oracle[i]));
    }
    uint8_t bytes[640],sample[256];
    for(unsigned value=0;value<256;++value) {
        memset(sample,(int)value,sizeof(sample));
        poly_sample_keygen_f(&a,sample);
        for(unsigned i=0;i<512;++i) {
            unsigned s=2*(i%4);
            CHECK(a.coeffs[i]==(int)((value>>s)&1)-(int)((value>>(s+1))&1));
        }
        poly_sample_keygen_g(&a,sample);
        for(unsigned i=0;i<512;++i) {
            unsigned s=4*(i%2);
            CHECK(a.coeffs[i]==(int)((value>>s)&1)+(int)((value>>(s+1))&1)-(int)((value>>(s+2))&1)-(int)((value>>(s+3))&1));
        }
    }
    for(unsigned i=0;i<512;++i) a.coeffs[i]=(int16_t)((i*i)%769);
    pack_pk(bytes,&a); unpack_pk(&b,bytes);
    CHECK(memcmp(a.coeffs,b.coeffs,sizeof(a.coeffs))==0);
    for(size_t bit=0;bit<5120;++bit)
        CHECK(((bytes[bit/8]>>(bit%8))&1)==(((unsigned)a.coeffs[bit/10]>>(bit%10))&1));
    /* Decode against an independent exhaustive nearest-codeword search, allowing
     * ties but requiring a minimum cost. The submitted nibble basis is explicit. */
    const unsigned basis[4]={0x55,0x0f,0x3c,0xf0};
    for(unsigned trial=0;trial<10016;++trial) {
        int16_t vec[16]; uint64_t costs[16],best=UINT64_MAX;
        for(unsigned j=0;j<16;++j) vec[j]=(int16_t)(word()%769);
        if(trial<16) for(unsigned j=0;j<16;++j) {
            unsigned code=0;
            for(unsigned k=0;k<4;++k) if((trial>>k)&1) code^=basis[k];
            vec[j]=(int16_t)(((code>>(j%8))&1)*385);
        }
        for(unsigned m=0;m<16;++m) {
            unsigned code=0; costs[m]=0;
            for(unsigned k=0;k<4;++k) if((m>>k)&1) code^=basis[k];
            CHECK(encode_e8((uint8_t)m)==code);
            for(unsigned j=0;j<16;++j) {
                int d=modq((int)vec[j]-(int)((code>>(j%8))&1u)*385);
                if(d>384) d=769-d;
                costs[m]+=(uint64_t)d*d;
            }
            if(costs[m]<best) best=costs[m];
        }
        unsigned decoded=decode_e8(vec);
        CHECK(decoded<16&&costs[decoded]==best);
        if(trial<16) CHECK(decoded==trial);
    }
    return 0;
}
int main(void)
{
    CHECK(kernels()==0);
    DRNG_ctx rng;
    uint8_t seed[32]={1},pk[640],sk[864],ct[512],ss[32],got[32],again[32],fallback[64],input[577];
    CHECK(init_random_number(&rng,seed,32)==0);
    CHECK(pqc_dtrulight_keypair_with_rng(pk,640,sk,864,random_bytes,&rng)==0);
    CHECK(pqc_dtrulight_encaps_with_rng(ct,512,ss,32,pk,640,random_bytes,&rng)==0);
    CHECK(pqc_dtrulight_decaps_checked(got,32,ct,512,sk,864)==0&&!memcmp(ss,got,32));
    memcpy(input,pk,33); memcpy(input+33,sk+832,32);
    for(size_t i=0;i<512;++i) {
        ct[i]^=1;
        CHECK(pqc_dtrulight_decaps_checked(got,32,ct,512,sk,864)==0);
        CHECK(pqc_dtrulight_decaps_checked(again,32,ct,512,sk,864)==0);
        memcpy(input+65,ct,512);
        CHECK(pseudohash(512,input,sizeof(input)*8,fallback)==0);
        CHECK(!memcmp(got,again,32)&&!memcmp(got,fallback,32)&&memcmp(got,ss,32));
        ct[i]^=1;
    }
    /* Regression of the specified ID(pk) binding, using an invalid ciphertext
     * and two supplied key encodings whose fixed public-key prefixes differ. */
    ct[0]^=1;
    CHECK(pqc_dtrulight_decaps_checked(got,32,ct,512,sk,864)==0);
    sk[192]^=1;
    CHECK(pqc_dtrulight_decaps_checked(again,32,ct,512,sk,864)==0&&memcmp(got,again,32));
    input[0]^=1; memcpy(input+65,ct,512);
    CHECK(pseudohash(512,input,sizeof(input)*8,fallback)==0&&!memcmp(again,fallback,32));
    sk[192]^=1; ct[0]^=1;
    uint8_t one=0;
    memset(got,0xa5,32);
    CHECK(pqc_dtrulight_decaps_checked(got,32,&one,1,sk,864)!=0&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_decaps_checked(got,32,&one,SIZE_MAX,sk,864)!=0&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_decaps_checked(got,32,ct,512,&one,1)!=0&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_decaps_checked(got,31,ct,512,sk,864)!=0&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_decaps_checked(got,32,NULL,512,sk,864)!=0&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_decaps_checked(NULL,32,ct,512,sk,864)!=0);
    memset(ct,0xa5,512);
    CHECK(pqc_dtrulight_encaps_with_rng(ct,512,got,32,&one,1,random_bytes,&rng)!=0&&all(ct,512,0xa5)&&all(got,32,0xa5));
    CHECK(pqc_dtrulight_encaps_with_rng(ct,511,got,32,pk,640,random_bytes,&rng)!=0&&all(ct,512,0xa5));
    CHECK(pqc_dtrulight_encaps_with_rng(ct,512,got,31,pk,640,random_bytes,&rng)!=0&&all(got,32,0xa5));
    memset(pk,0xa5,640); memset(sk,0xa5,864);
    CHECK(pqc_dtrulight_keypair_with_rng(pk,639,sk,864,random_bytes,&rng)!=0&&all(pk,640,0xa5)&&all(sk,864,0xa5));
    CHECK(pqc_dtrulight_keypair_with_rng(pk,640,sk,863,random_bytes,&rng)!=0&&all(pk,640,0xa5)&&all(sk,864,0xa5));
    /* Malformed fixed-size encodings exercise all coefficient extremes. */
    memset(pk,0xff,640); memset(sk,0xff,864); memset(ct,0xff,512);
    CHECK(pqc_dtrulight_encaps_with_rng(ct,512,ss,32,pk,640,random_bytes,&rng)==0);
    CHECK(pqc_dtrulight_decaps_checked(got,32,ct,512,sk,864)==0);
    puts("DTRU-Light: schoolbook NTT, 200000 Montgomery cases, CBD/packing, 10016 decoder cases, 512 exact implicit rejections and API boundaries passed");
    return 0;
}
