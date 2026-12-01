#include "poly/gf2x.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"GF2x check line %d: %s\n",__LINE__,#x); return 1; } } while (0)
static uint64_t random_word(void) {
    static uint64_t state=UINT64_C(0x123456789abcdef1);
    state^=state<<13; state^=state>>7; state^=state<<17; return state;
}
/* Direct polynomial definition, deliberately unrelated to the word-level
 * Karatsuba and folded-product implementation. Input tail bits are ignored. */
static void oracle(uint64_t *out,const uint64_t *a,const uint64_t *b,size_t bits) {
    memset(out,0,((bits+63)/64)*sizeof(*out));
    for(size_t i=0;i<bits;i++) if((a[i/64]>>(i%64))&1)
        for(size_t j=0;j<bits;j++) if((b[j/64]>>(j%64))&1) {
            size_t k=(i+j)%bits;
            out[k/64]^=UINT64_C(1)<<(k%64);
        }
}
static int run_size(size_t bits) {
    size_t n=(bits+63)/64, words=pqc_gf2x_cyclic_workspace_words(bits);
    CHECK(words>=4*n);
    uint64_t *a=malloc(n*8),*b=malloc(n*8),*want=malloc(n*8),*out=malloc((n+2)*8),*copy=malloc(n*8),*w=malloc((words+2)*8);
    CHECK(a&&b&&want&&out&&copy&&w);
    const uint64_t guard=UINT64_C(0x87de12609ab456f3);
    w[0]=w[words+1]=out[0]=out[n+1]=guard;
    for(int trial=0;trial<3;trial++) {
        for(size_t i=0;i<n;i++) { a[i]=random_word(); b[i]=random_word(); }
        /* Exercise nonzero unused high bits, including nbits=1. */
        if(bits%64) { a[n-1]|=UINT64_MAX<<(bits%64);b[n-1]|=UINT64_MAX<<(bits%64); }
        oracle(want,a,b,bits);
        CHECK(pqc_gf2x_mul_cyclic(out+1,a,b,bits,w+1,words)==0);
        CHECK(!memcmp(out+1,want,n*8));
        CHECK(w[0]==guard&&w[words+1]==guard&&out[0]==guard&&out[n+1]==guard);
        if(bits%64) CHECK(out[n]>>(bits%64)==0);
        memcpy(copy,a,n*8);
        CHECK(pqc_gf2x_mul_cyclic(copy,copy,b,bits,w+1,words)==0);
        CHECK(!memcmp(copy,want,n*8));
        memcpy(copy,b,n*8);
        CHECK(pqc_gf2x_mul_cyclic(copy,a,copy,bits,w+1,words)==0);
        CHECK(!memcmp(copy,want,n*8));
    }
    oracle(want,a,a,bits);memcpy(copy,a,n*8);
    CHECK(pqc_gf2x_mul_cyclic(copy,copy,copy,bits,w+1,words)==0);
    CHECK(!memcmp(copy,want,n*8));
    memset(out+1,0xa5,n*8);memset(w+1,0x5a,words*8);
    CHECK(pqc_gf2x_mul_cyclic(out+1,a,b,bits,w+1,words-1)==-1);
    CHECK(pqc_gf2x_mul_cyclic(out+1,NULL,b,bits,w+1,words)==-1);
    CHECK(pqc_gf2x_mul_cyclic(out+1,a,NULL,bits,w+1,words)==-1);
    CHECK(pqc_gf2x_mul_cyclic(NULL,a,b,bits,w+1,words)==-1);
    CHECK(pqc_gf2x_mul_cyclic(out+1,a,b,bits,NULL,words)==-1);
    CHECK(pqc_gf2x_mul_cyclic(out+1,a,b,0,w+1,words)==-1);
    CHECK(pqc_gf2x_mul_cyclic(out+1,a,b,SIZE_MAX,w+1,words)==-1);
    for(size_t i=0;i<n;i++)CHECK(out[i+1]==UINT64_C(0xa5a5a5a5a5a5a5a5));
    for(size_t i=0;i<words;i++)CHECK(w[i+1]==UINT64_C(0x5a5a5a5a5a5a5a5a));
    CHECK(w[0]==guard&&w[words+1]==guard&&out[0]==guard&&out[n+1]==guard);
    free(a);free(b);free(want);free(out);free(copy);free(w);return 0;
}
int main(void) {
    const size_t lengths[]={1,2,7,8,63,64,65,127,128,129,255,256,257,511,512,513,1023,1024,1025,1088,1089,2048,2049,4097};
    CHECK(pqc_gf2x_cyclic_workspace_words(0)==0);
    CHECK(pqc_gf2x_cyclic_workspace_words(SIZE_MAX)==0);
    CHECK(pqc_gf2x_cyclic_workspace_words(15373)==4596);
    /* Large odd recursion accounting checked without allocating large arrays.
     * n=2^24+1 words needs more scratch than a naive 16*n bound. */
    if(SIZE_MAX>UINT32_MAX) {
        size_t n=((size_t)1<<24)+1,expected=4*n;
        for(size_t m=n;m>16;m=m/2+m%2)expected+=8*m;
        CHECK(pqc_gf2x_cyclic_workspace_words(n*64)==expected);
        CHECK(expected>20*n);
    }
    for(size_t i=0;i<sizeof(lengths)/sizeof(*lengths);i++)CHECK(run_size(lengths[i])==0);
    puts("GF2x: 24 sizes, independent cyclic products, alias/tail/overflow/workspace boundaries passed");
    return 0;
}
