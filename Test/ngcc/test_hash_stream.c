#include "ngcc/hash_stream.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Existing independent one-shot ICCS mapper, sharing the SM3 compressor.
 * Complete archived-reference validation is recorded in external evidence. */
int pseudohash(int,const unsigned char*,unsigned long long,unsigned char*);
int __real_sm3_init(sm3_ctx *);
int __real_sm3_update(sm3_ctx *,const void *,size_t);
int __real_sm3_final(uint8_t *,sm3_ctx *);
static unsigned calls, fail_at;
int __wrap_sm3_init(sm3_ctx *c) { ++calls; return calls == fail_at ? 0 : __real_sm3_init(c); }
int __wrap_sm3_update(sm3_ctx *c,const void *m,size_t n) { ++calls; return calls == fail_at ? 0 : __real_sm3_update(c,m,n); }
int __wrap_sm3_final(uint8_t *o,sm3_ctx *c) { ++calls; return calls == fail_at ? 0 : __real_sm3_final(o,c); }
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); return 1; } } while (0)
static int filled(const void *p,size_t n,uint8_t v) {
    const uint8_t *b=p; for (size_t i=0;i<n;++i) if(b[i]!=v)return 0; return 1;
}
int main(void) {
    uint8_t input[4097], expected[64], output[64];
    for (size_t i=0;i<sizeof(input);++i) input[i]=(uint8_t)(i*71u+(i>>2));
    const size_t sizes[]={0,1,2,31,32,55,56,62,63,64,65,127,128,129,255,256,257,1023,4096};
    unsigned comparisons=0;
    for(size_t t=0;t<sizeof(sizes)/sizeof(*sizes);++t) {
        size_t n=sizes[t];
        CHECK(pseudohash(512,input,(unsigned long long)n*8,expected)==0);
        for(size_t split=0;split<8;++split) {
            pqc_ngcc_hash512 a,b;
            CHECK(!pqc_ngcc_hash512_init(&a));
            size_t first=n*split/7;
            CHECK(!pqc_ngcc_hash512_update(&a,input,first));
            b=a;
            CHECK(!pqc_ngcc_hash512_update(&a,input+first,n-first));
            CHECK(!pqc_ngcc_hash512_update(&a,NULL,0));
            pqc_ngcc_hash512 saved=a;
            CHECK(!pqc_ngcc_hash512_final(&a,output));
            CHECK(!memcmp(&a,&saved,sizeof(a)) && !memcmp(output,expected,64));
            CHECK(!pqc_ngcc_hash512_final(&a,output) && !memcmp(output,expected,64));
            CHECK(!pqc_ngcc_hash512_update(&b,input+first,n-first));
            CHECK(!pqc_ngcc_hash512_final(&b,output) && !memcmp(output,expected,64));
            pqc_ngcc_hash512_clear(&a); CHECK(filled(&a,sizeof(a),0));
            pqc_ngcc_hash512_clear(&b); ++comparisons;
        }
    }
    /* Prefix finalization must not consume the message: append one byte. */
    pqc_ngcc_hash512 a,b;
    CHECK(!pqc_ngcc_hash512_init(&a));
    CHECK(!pqc_ngcc_hash512_update(&a,input,64));
    CHECK(!pqc_ngcc_hash512_final(&a,output));
    CHECK(!pqc_ngcc_hash512_update(&a,input+64,1));
    CHECK(!pqc_ngcc_hash512_final(&a,output));
    CHECK(!pseudohash(512,input,65*8,expected) && !memcmp(output,expected,64));
    b=a; memset(output,0xa5,sizeof(output));
    CHECK(pqc_ngcc_hash512_init(NULL)==-1);
    CHECK(pqc_ngcc_hash512_update(&a,NULL,1)==-1 && !memcmp(&a,&b,sizeof(a)));
    CHECK(pqc_ngcc_hash512_update(&a,input,SIZE_MAX)==-1 && !memcmp(&a,&b,sizeof(a)));
    CHECK(pqc_ngcc_hash512_final(NULL,output)==-1 && filled(output,64,0xa5));
    CHECK(pqc_ngcc_hash512_final(&a,NULL)==-1 && !memcmp(&a,&b,sizeof(a)));
    pqc_ngcc_hash512_clear(&a);
    CHECK(pqc_ngcc_hash512_update(&a,input,1)==-1);
    CHECK(pqc_ngcc_hash512_final(&a,output)==-1 && filled(output,64,0xa5));
    /* White-box length-bound probes reject before dereferencing input. */
    a=b; a.input_bytes=PQC_NGCC_HASH512_MAX_INPUT_BYTES;
    b=a;
    CHECK(pqc_ngcc_hash512_update(&a,input,1)==-1 && !memcmp(&a,&b,sizeof(a)));
    a.input_bytes=PQC_NGCC_HASH512_MAX_INPUT_BYTES+1;
    CHECK(pqc_ngcc_hash512_update(&a,NULL,0)==-1);
    CHECK(pqc_ngcc_hash512_final(&a,output)==-1 && filled(output,64,0xa5));
    unsigned failures=0;
    for(unsigned mode=0;mode<3;++mode) {
        fail_at=0;
        CHECK(!pqc_ngcc_hash512_init(&a));
        CHECK(!pqc_ngcc_hash512_update(&a,input,129));
        calls=0;
        if(mode==0)CHECK(!pqc_ngcc_hash512_init(&a));
        else if(mode==1)CHECK(!pqc_ngcc_hash512_update(&a,input,129));
        else CHECK(!pqc_ngcc_hash512_final(&a,output));
        unsigned total=calls;
        for(unsigned f=1;f<=total;++f) {
            fail_at=0; CHECK(!pqc_ngcc_hash512_init(&a));
            CHECK(!pqc_ngcc_hash512_update(&a,input,129));
            b=a; calls=0;fail_at=f;memset(output,0xa5,64);
            int rc=mode==0?pqc_ngcc_hash512_init(&a):mode==1?
                pqc_ngcc_hash512_update(&a,input,129):pqc_ngcc_hash512_final(&a,output);
            CHECK(rc==-1 && !memcmp(&a,&b,sizeof(a)));
            CHECK(filled(output,64,mode==2?0:0xa5)); ++failures;
        }
    }
    fail_at=0;pqc_ngcc_hash512_clear(&a);pqc_ngcc_hash512_clear(&b);
    printf("hash512: %u independent split/clone comparisons, %u primitive failures; contracts passed\n",comparisons,failures);
    return 0;
}
