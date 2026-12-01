#include "ngcc/xof.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"XOF contract line %d\n",__LINE__);return 1;}}while(0)
static unsigned mode,inject,calls,finals;
int __real_sm3_init(sm3_ctx *);
int __wrap_sm3_init(sm3_ctx *s){int rc=__real_sm3_init(s);if(mode==1&&++calls==inject)return 0;return rc;}
int __real_sm3_update(sm3_ctx *,const void *,size_t);
int __wrap_sm3_update(sm3_ctx *s,const void *p,size_t n){int rc=__real_sm3_update(s,p,n);if(mode==2&&++calls==inject)return 0;return rc;}
int __real_sm3_final(uint8_t [32],sm3_ctx *);
int __wrap_sm3_final(uint8_t out[32],sm3_ctx *s){int rc=__real_sm3_final(out,s);++finals;if(mode==3&&++calls==inject)return 0;return rc;}
static int zero(const void *p,size_t n){const uint8_t *b=p;unsigned x=0;for(size_t i=0;i<n;++i)x|=b[i];return !x;}
int main(void)
{
    uint8_t input[177],oracle[16384],out[16384],snapshot[16384];for(unsigned i=0;i<177;++i)input[i]=(uint8_t)(i*77+31);
    CHECK(!pseudoXOF(sizeof oracle*8,input,sizeof input*8,oracle));
    for(unsigned offset=0;offset<=257;++offset)for(unsigned n=0;n<=129;++n){
        finals=0;CHECK(!pqc_ngcc_xof_range(out,n,input,sizeof input,offset));CHECK(!memcmp(out,oracle+offset,n));CHECK(finals==(n?(n+31)/32+1:0));
    }
    static const size_t input_lengths[]={0,1,31,32,63,64,65,127,128,129,177};
    for(unsigned k=0;k<sizeof input_lengths/sizeof *input_lengths;++k){
        CHECK(!pseudoXOF(512*8,input,input_lengths[k]*8,oracle));
        CHECK(!pqc_ngcc_xof_range(out,257,input,input_lengths[k],31));CHECK(!memcmp(out,oracle+31,257));
    }
    CHECK(!pseudoXOF(sizeof oracle*8,input,sizeof input*8,oracle));
    pqc_ngcc_xof s,before;CHECK(!pqc_ngcc_xof_init(&s,input,sizeof input));size_t offset=0;
    for(unsigned n=0;n<129;++n){CHECK(!pqc_ngcc_xof_bytes(&s,out,n));CHECK(!memcmp(out,oracle+offset,n));offset+=n;}
    CHECK(offset==8256);
    memset(out,0xa5,sizeof out);memcpy(snapshot,out,sizeof out);before=s;
    CHECK(pqc_ngcc_xof_range(out,1,NULL,1,0));CHECK(pqc_ngcc_xof_range(NULL,1,input,177,0));CHECK(pqc_ngcc_xof_range(out,1,input,177,UINT64_MAX));CHECK(pqc_ngcc_xof_range(out,SIZE_MAX,input,177,0));CHECK(!memcmp(out,snapshot,sizeof out));
    CHECK(pqc_ngcc_xof_bytes(&s,NULL,1));CHECK(!memcmp(&s,&before,sizeof s));
    /* A tiny actual buffer with an excessive declared size must be rejected
     * before absorption; successful reads at that size are not attempted. */
    const size_t too_long=(size_t)PQC_NGCC_XOF_MAX_INPUT_BYTES+1;
    CHECK(pqc_ngcc_xof_init(&s,input,too_long));CHECK(!memcmp(&s,&before,sizeof s));
    CHECK(pqc_ngcc_xof_range(out,1,input,too_long,0));CHECK(!memcmp(out,snapshot,sizeof out));
    CHECK(pqc_ngcc_xof_range(NULL,0,input,too_long,0));
    for(mode=1;mode<=3;++mode){
        calls=0;inject=0;CHECK(!pqc_ngcc_xof_range(out,97,input,177,7));unsigned total=calls;CHECK(total);
        for(inject=1;inject<=total;++inject){calls=0;memset(out,0xa5,97);CHECK(pqc_ngcc_xof_range(out,97,input,177,7));CHECK(zero(out,97));}
    }
    mode=0;CHECK(!pqc_ngcc_xof_init(&s,input,177));CHECK(!pqc_ngcc_xof_bytes(&s,out,3));before=s;
    for(mode=2;mode<=3;++mode){calls=0;inject=1;memset(out,0xa5,97);CHECK(pqc_ngcc_xof_bytes(&s,out,97));CHECK(zero(out,97));CHECK(!memcmp(&s,&before,sizeof s));}
    mode=0;pqc_ngcc_xof_clear(&s);CHECK(zero(&s,sizeof s));
    uint8_t framed[181];memcpy(framed,input,177);memset(framed+177,0xff,4);CHECK(!sm3hash(256,framed,sizeof framed*8,oracle));
    const uint64_t max=UINT64_C(0xffffffff)*32-1;
    CHECK(!pqc_ngcc_xof_range(out,31,input,177,max-31));CHECK(!memcmp(out,oracle,31));
    CHECK(!pqc_ngcc_xof_range(out,1,input,177,max-1));CHECK(out[0]==oracle[30]);CHECK(pqc_ngcc_xof_range(out,2,input,177,max-1));
    puts("NGCC XOF: every offset0..257/length0..129, incremental chunks, fixed block counts, limit guards and all SM3 failures passed");return 0;
}
