#include "internal.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>
int pqc_oaep_hash(uint8_t *out,size_t n,uint8_t domain,const uint8_t *input,size_t len)
{
    uint8_t framed[1054];if(!out||!input)return -1;
    if(!((domain==0&&n==32&&len==1053)||(domain==1&&n==162&&len==162)||(domain==5&&n==64&&len==356)))return -1;
    framed[0]=domain;memcpy(framed+1,input,len);
    int rc=domain==0?sm3hash(256,framed,(len+1)*8,out):pseudoXOF(n*8,framed,(len+1)*8,out);
    pqc_secure_clear(framed,sizeof framed);return rc?-1:0;
}
