#include "../../alg/ngcc_flit/internal.h"
#include "../../alg/ngcc_flit/reference/decode.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FLIT contract line %d\n",__LINE__); return 1; } } while (0)
static int random_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int filled(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
static int operators(void)
{
    poly a,b;
    poly_f1 inv;
    uint8_t encoded[615], compressed[512], seed[32]={0}, input[33], stream[256];
    /* Every canonical coefficient, with independently evaluated rounding. */
    for (unsigned k=0;k<2;++k) {
        for (unsigned i=0;i<N;++i) a.coeffs[i]=(int16_t)((i+512*k)%Q);
        poly_to_bytes(encoded,&a); poly_from_bytes(&b,encoded);
        CHECK(!memcmp(&a,&b,sizeof(a)));
        poly_compress_and_pack(compressed,&a);
        for (unsigned i=0;i<N;++i)
            CHECK(compressed[i]==(uint8_t)(((unsigned)a.coeffs[i]*256+384)/769));
        poly_unpack_and_decompress(&b,compressed);
        for (unsigned i=0;i<N;++i) CHECK(b.coeffs[i]==(compressed[i]*769+128)/256);
    }
    /* Independent bit extraction checks both submitted sampler distributions. */
    for (unsigned k=0;k<8;++k) {
        seed[k]=(uint8_t)(k+41); memcpy(input,seed,32); input[32]=(uint8_t)k;
        for (unsigned wide=0;wide<2;++wide) {
            CHECK(!poly_sample(&a,seed,(uint8_t)k,(int)wide));
            CHECK(!pseudoXOF((wide?256:192)*8,input,33*8,stream));
            unsigned bits=wide?4:3;
            for (unsigned i=0;i<N;++i) {
                unsigned v=0;
                for (unsigned j=0;j<bits;++j) {
                    unsigned bit=i*bits+j;
                    v|=((stream[bit/8]>>(bit%8))&1u)<<j;
                }
                int expected=wide ? (v<5?1:v<10?-1:0) : (v==0?1:v==1?-1:0);
                CHECK(a.coeffs[i]==expected);
            }
        }
        /* The F2 inverse is checked by direct cyclic convolution, independently
         * of the packed Newton algorithm. Adjust parity to ensure invertibility. */
        unsigned parity=0;
        for (unsigned i=0;i<256;++i) parity^=(unsigned)(a.coeffs[i]+a.coeffs[i+256])&1u;
        if (!parity) a.coeffs[0]^=1;
        CHECK(poly_inv_in_F2(&inv,&a)==1);
        for (unsigned i=0;i<256;++i) {
            unsigned coeff=0;
            for (unsigned j=0;j<256;++j) {
                unsigned x=(unsigned)(a.coeffs[j]+a.coeffs[j+256])&1u;
                coeff^=x & (unsigned)inv.coeffs[(i+256-j)%256];
            }
            CHECK(coeff==(i==0));
        }
    }
    memset(&a,0,sizeof(a)); CHECK(poly_inv_in_F2(&inv,&a)==0);
    return 0;
}
int main(void)
{
    uint8_t pk[615],sk[1351],ct[512],ss[32],got[32],again[32],fallback[64],expected[32];
    uint8_t seed[64]={1}; DRNG_ctx rng;
    CHECK(!operators());
    CHECK(!init_random_number(&rng,seed,sizeof(seed)));
    CHECK(!pqc_flit_keypair_with_rng(pk,615,sk,1351,random_bytes,&rng));
    CHECK(!pqc_flit_encaps_with_rng(ct,512,ss,32,pk,615,random_bytes,&rng));
    CHECK(!pqc_flit_decaps_checked(got,32,ct,512,sk,1351)); CHECK(!memcmp(got,ss,32));
    ct[0]^=1;
    CHECK(!pqc_flit_decaps_checked(got,32,ct,512,sk,1351));
    CHECK(!pqc_flit_decaps_checked(again,32,ct,512,sk,1351));
    CHECK(!memcmp(got,again,32)); CHECK(memcmp(got,ss,32));
    memcpy(fallback,sk+1319,32); CHECK(!sm3hash(256,ct,512*8,fallback+32));
    CHECK(!pseudoXOF(256,fallback,64*8,expected)); CHECK(!memcmp(got,expected,32));
    /* Length rejection must precede any buffer use and leave outputs untouched. */
    memset(pk,0xa5,sizeof(pk)); memset(sk,0xa5,sizeof(sk));
    memset(ct,0xa5,sizeof(ct)); memset(ss,0xa5,sizeof(ss));
    CHECK(pqc_flit_keypair_with_rng(pk,614,sk,1351,random_bytes,&rng));
    CHECK(pqc_flit_keypair_with_rng(pk,615,sk,1350,random_bytes,&rng));
    CHECK(pqc_flit_keypair_with_rng(NULL,615,sk,1351,random_bytes,&rng));
    CHECK(pqc_flit_keypair_with_rng(pk,615,NULL,1351,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(ct,511,ss,32,pk,615,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(ct,512,ss,31,pk,615,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(ct,512,ss,32,pk,614,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(ct,512,ss,32,NULL,615,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(NULL,512,ss,32,pk,615,random_bytes,&rng));
    CHECK(pqc_flit_encaps_with_rng(ct,512,NULL,32,pk,615,random_bytes,&rng));
    CHECK(pqc_flit_decaps_checked(ss,31,ct,512,sk,1351));
    CHECK(pqc_flit_decaps_checked(ss,32,ct,511,sk,1351));
    CHECK(pqc_flit_decaps_checked(ss,32,ct,512,sk,1350));
    CHECK(pqc_flit_decaps_checked(NULL,32,ct,512,sk,1351));
    CHECK(pqc_flit_decaps_checked(ss,32,NULL,512,sk,1351));
    CHECK(pqc_flit_decaps_checked(ss,32,ct,512,NULL,1351));
    CHECK(filled(pk,615,0xa5)&&filled(sk,1351,0xa5)&&filled(ct,512,0xa5)&&filled(ss,32,0xa5));
    const pqc_kem *a=pqc_ngcc_flit_algorithm();
    CHECK(a&&a->public_key_bytes==615&&a->secret_key_bytes==1351&&a->ciphertext_bytes==512&&a->shared_secret_bytes==32);
    CHECK(!a->keypair(pk,sk)); CHECK(!a->encaps(ct,ss,pk));
    CHECK(!a->decaps(got,ct,sk)); CHECK(!memcmp(ss,got,32));
    puts("FLIT128: independent codecs/samplers/F2 inverse, API and implicit rejection passed");
    return 0;
}
