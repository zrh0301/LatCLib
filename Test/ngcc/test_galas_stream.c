#include "reference/xof.h"
#include "ngcc/auxfunc.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"Galas stream line%d\n",__LINE__);return 1;}}while(0)
static int oracle(uint8_t out[192],const uint8_t *input,size_t n,int hash) {
    if(!hash)return pseudoXOF(192*8,input,n*8,out);
    uint8_t framed[4100];memcpy(framed,input,n);
    for(unsigned c=0;c<3;++c){framed[n]=(uint8_t)c;framed[n+1]=framed[n+2]=framed[n+3]=0;if(pseudohash(512,framed,(n+4)*8,out+64*c))return -1;}
    return 0;
}
int main(void) {
    uint8_t input[4096],out[192],expected[192];unsigned cases=0;
    for(unsigned i=0;i<sizeof input;++i)input[i]=(uint8_t)(i*19+(i>>3));
    const size_t sizes[]={0,1,20,44,45,48,63,64,65,127,128,129,1023,4096};
    const xof_domain_t domains[]={XOF_DOMAIN_H0,XOF_DOMAIN_H1,XOF_DOMAIN_H2,XOF_DOMAIN_H3,XOF_DOMAIN_H4,XOF_DOMAIN_TREE_PRG,XOF_DOMAIN_LEAF,XOF_DOMAIN_KDF};
    for(unsigned d=0;d<sizeof(domains)/sizeof(*domains);++d)for(unsigned k=0;k<sizeof(sizes)/sizeof(*sizes);++k){
        const int hash=XOF_IS_HASH_DOMAIN(domains[d]);size_t n=sizes[k];if(!hash&&n>64)continue;
        CHECK(!oracle(expected,input,n,hash));
        for(unsigned split=0;split<4;++split){
            galas_operation op={0};xof_ctx a,b;size_t first=n*split/3;
            xof_init(&op,&a,160,domains[d]);xof_update(&a,input,first);b=a;
            xof_update(&a,input+first,n-first);xof_final(&a);
            xof_squeeze(&a,out,1);xof_squeeze(&a,out+1,63);xof_squeeze(&a,out+64,31);xof_squeeze(&a,out+95,97);
            CHECK(!op.failed&&!memcmp(out,expected,sizeof out));
            xof_update(&b,input+first,n-first);xof_squeeze(&b,out,192);
            CHECK(!op.failed&&!memcmp(out,expected,sizeof out));xof_clear(&a);xof_clear(&b);++cases;
        }
    }
    galas_operation op={0};xof_ctx a;
    xof_init(&op,&a,160,XOF_DOMAIN_TREE_PRG);xof_update(&a,input,65);CHECK(op.failed);xof_clear(&a);
    op.failed=0;xof_init(&op,&a,160,XOF_DOMAIN_H1);xof_update(&a,NULL,1);CHECK(op.failed);xof_clear(&a);
    op.failed=0;xof_init(&op,&a,160,XOF_DOMAIN_H2);xof_final(&a);xof_update(&a,input,1);CHECK(op.failed);xof_clear(&a);
    op.failed=0;xof_init(&op,&a,160,XOF_DOMAIN_H3);xof_update(&a,input,SIZE_MAX);CHECK(op.failed);xof_clear(&a);
    op.failed=0;xof_init(&op,&a,160,XOF_DOMAIN_H4);xof_squeeze(&a,out,SIZE_MAX);CHECK(op.failed);xof_clear(&a);
    op.failed=0;xof_init(&op,&a,256,XOF_DOMAIN_H1);CHECK(op.failed);xof_clear(&a);
    printf("Galas stream: %u independent counter/domain/split/clone comparisons and boundary guards passed\n",cases);return 0;
}
