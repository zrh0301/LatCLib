/* Digest is pinned to the independently compiled submitted reference.
 * Also compare noiseless messages with the algebraic two-coordinate code. */
#include "poly.h"
#include "minal.h"
#include "reduce.h"
#include "test_kat_digest.h"
static void word(pqc_test_sha256_t *h,uint16_t x)
{uint8_t b[2]={(uint8_t)x,(uint8_t)(x>>8)};pqc_test_sha256_update(h,b,2);}
int main(int argc,char **argv)
{
    pqc_test_sha256_t hash;char hex[65];pqc_test_sha256_init(&hash);
    for(unsigned m=0;m<16;++m) {
        uint8_t bits[4]={(uint8_t)((m>>3)&1),(uint8_t)((m>>2)&1),(uint8_t)((m>>1)&1),(uint8_t)(m&1)};
        int16_t cw[2];minal_b2_code_encode(cw,bits);
        if(cw[0]!=1665*bits[0]+832*bits[2]+220*bits[3]||cw[1]!=1665*bits[1]+832*bits[3]+220*bits[2]||minal_b2_code_decode(cw)!=m)return 1;
        word(&hash,(uint16_t)cw[0]);word(&hash,(uint16_t)cw[1]);
    }
    uint32_t state=0x54ca19;
    for(unsigned i=0;i<65536;++i) {
        int16_t p[2];
        for(unsigned j=0;j<2;++j){state=state*1664525u+1013904223u;p[j]=(int16_t)(state%3690);}
        word(&hash,minal_b2_code_decode(p));
    }
    /* Pin the deliberate submitted representative behavior. */
    int16_t pair[2]={2914,3443};if(minal_b2_code_decode(pair)!=10)return 2;
    pair[1]-=3329;if(minal_b2_code_decode(pair)!=0)return 3;
    for(unsigned x=0;x<3690;++x) {
        poly a,b;uint8_t packed[96];
        for(unsigned j=0;j<64;++j)a.coeffs[j]=(uint16_t)((x+j)%3690);
        poly_compress(packed,&a);pqc_test_sha256_update(&hash,packed,48);
        poly_decompress(&b,packed);for(unsigned j=0;j<64;++j)word(&hash,b.coeffs[j]);
        poly_tobytes(packed,&a);pqc_test_sha256_update(&hash,packed,96);
        poly_frombytes(&b,packed);if(memcmp(&a,&b,sizeof(a)))return 4;
        poly_sub(&b,&a,&b);for(unsigned j=0;j<64;++j)word(&hash,b.coeffs[j]);
    }
    pqc_test_sha256_final(&hash,hex);
    if(argc==2&&!strcmp(argv[1],"--digest")){puts(hex);return 0;}
    if(strcmp(hex,"84964a5034a432380e1e7b4ea219f83e4d4baa8d9717c999b336bd954e5f0fe3")){fprintf(stderr,"Rudraksh codec mismatch %s\n",hex);return 5;}
    puts("Rudraksh: 16 noiseless symbols, 65536 submitted decoder cases and 3690 codec vectors match");return 0;
}
