/* Opt-in POSIX regression: one update larger than 2^32 bytes. A read-only
 * anonymous mapping supplies zero pages without allocating 4 GiB of RAM. */
#define _DEFAULT_SOURCE
#include "sym/sm3.h"
#include <sys/mman.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
int main(int argc,char **argv)
{
    if(SIZE_MAX<=UINT32_MAX)return 77;
    const size_t n=(size_t)(UINT64_C(1)<<32)+65;
    void *data=mmap(NULL,n,PROT_READ,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(data==MAP_FAILED){perror("SM3 large mmap");return 1;}
    uint8_t prefix[61],digest[32];char hex[65];sm3_ctx ctx;
    memset(prefix,0xa5,sizeof(prefix));
    if(!sm3_init(&ctx)||!sm3_update(&ctx,prefix,sizeof(prefix))||!sm3_update(&ctx,data,n))return 2;
    unsigned low=ctx.bytes[0],high=ctx.bytes[1];
    if(!sm3_final(digest,&ctx)||munmap(data,n))return 3;
    for(unsigned i=0;i<32;++i)sprintf(hex+2*i,"%02x",digest[i]);
    printf("SM3 bytes high=%u low=%u sha=%s\n",high,low,hex);
    if(argc==2&&!strcmp(argv[1],"--emit"))return 0;
    return high!=1||low!=126||strcmp(hex,"cb075a9935f09d8d39cf76eeb3cb336f23c71b47034edb14842cb5dd6834eb73");
}
