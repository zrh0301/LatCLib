#ifndef PQC_TEST_TRIQ_COMMON_H
#define PQC_TEST_TRIQ_COMMON_H
#include "ngcc/drng.h"
#include <stdio.h>
#include <string.h>
static int triq_random(void *ctx,uint8_t *out,size_t n)
{return get_random_number(ctx,out,(unsigned long long)n*8);}
static void triq_hex(FILE *f,const char *name,const uint8_t *p,size_t n)
{
    fprintf(f,"%s = ",name);for(size_t i=0;i<n;++i)fprintf(f,"%02X",p[i]);fputc('\n',f);
}
static void triq_field(FILE *f,const char *name,const uint8_t *p,size_t n)
{fprintf(f,"%s_Len = %zu\n",name,n);triq_hex(f,name,p,n);}
#endif
