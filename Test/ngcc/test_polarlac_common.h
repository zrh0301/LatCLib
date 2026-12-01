#ifndef PQC_TEST_POLARLAC_COMMON_H
#define PQC_TEST_POLARLAC_COMMON_H
#include "../../alg/ngcc_polarlac/internal.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"POLARLAC test line %d\n",__LINE__);return 1;}}while(0)
static int filled(const void *ptr,size_t n,uint8_t v){const uint8_t *p=ptr;for(size_t i=0;i<n;++i)if(p[i]!=v)return 0;return 1;}
typedef struct{uint32_t state;unsigned calls,fail_at;} random_state;
static int test_random(void *ctx,uint8_t *out,size_t n){random_state *r=ctx;++r->calls;for(size_t i=0;i<n;++i){r->state=r->state*1664525u+1013904223u;out[i]=(uint8_t)(r->state>>24);}return r->fail_at==r->calls?-1:0;}
#endif
