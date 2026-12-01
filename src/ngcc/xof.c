#include "ngcc/xof.h"
#include "util/secure_clear.h"
#include <string.h>
#define MAX_BYTES (UINT64_C(0xffffffff)*32-1)
int pqc_ngcc_xof_init(pqc_ngcc_xof *state,const uint8_t *input,size_t len)
{
    if(!state||(!input&&len)||len>PQC_NGCC_XOF_MAX_INPUT_BYTES)return -1;
    pqc_ngcc_xof local;memset(&local,0,sizeof local);
    int ok=sm3_init(&local.prefix)&&sm3_update(&local.prefix,input,len);
    local.next_counter=1;local.used=32;
    if(ok)*state=local;
    pqc_secure_clear(&local,sizeof local);return ok?0:-1;
}
int pqc_ngcc_xof_bytes(pqc_ngcc_xof *state,uint8_t *out,size_t len)
{
    if(!state||(!out&&len)||state->used>32||state->consumed>MAX_BYTES||len>MAX_BYTES-state->consumed)return -1;
    pqc_ngcc_xof local=*state;sm3_ctx hash;uint8_t counter[4];size_t offset=0;int rc=0;
    while(offset<len){
        if(local.used==32){
            if(!local.next_counter){rc=-1;break;}
            uint32_t n=local.next_counter;counter[0]=(uint8_t)(n>>24);counter[1]=(uint8_t)(n>>16);counter[2]=(uint8_t)(n>>8);counter[3]=(uint8_t)n;
            hash=local.prefix;
            if(!sm3_update(&hash,counter,4)||!sm3_final(local.block,&hash)){rc=-1;break;}
            local.next_counter++;local.used=0;
        }
        size_t take=32-local.used;if(take>len-offset)take=len-offset;
        memcpy(out+offset,local.block+local.used,take);offset+=take;local.used+=(unsigned)take;
    }
    if(!rc){local.consumed+=len;*state=local;}else if(out)pqc_secure_clear(out,len);
    pqc_secure_clear(&local,sizeof local);pqc_secure_clear(&hash,sizeof hash);pqc_secure_clear(counter,sizeof counter);return rc;
}
void pqc_ngcc_xof_clear(pqc_ngcc_xof *state)
{if(state)pqc_secure_clear(state,sizeof *state);}
static int range_block(uint8_t out[32],const sm3_ctx *prefix,uint64_t number)
{
    /* The required extra block can exceed the last permitted counter only
     * when those bytes are outside the requested slice. Hash the last block
     * again in that case, keeping the public-length work schedule unchanged. */
    uint64_t mask=-(uint64_t)(number>UINT32_MAX);
    uint32_t n=(uint32_t)((number&~mask)|(UINT32_MAX&mask));
    uint8_t counter[4]={(uint8_t)(n>>24),(uint8_t)(n>>16),(uint8_t)(n>>8),(uint8_t)n};
    sm3_ctx hash=*prefix;int ok=sm3_update(&hash,counter,4)&&sm3_final(out,&hash);
    pqc_secure_clear(&hash,sizeof hash);pqc_secure_clear(counter,sizeof counter);return ok?0:-1;
}
int pqc_ngcc_xof_range(uint8_t *out,size_t len,const uint8_t *input,size_t input_len,uint64_t offset)
{
    if((!out&&len)||(!input&&input_len)||input_len>PQC_NGCC_XOF_MAX_INPUT_BYTES||offset>MAX_BYTES||len>MAX_BYTES-offset)return -1;
    if(!len)return 0;
    sm3_ctx prefix;uint8_t left[32],right[32],aligned[64];
    int rc=!(sm3_init(&prefix)&&sm3_update(&prefix,input,input_len));
    uint64_t counter=offset/32+1;unsigned shift=(unsigned)(offset%32);size_t done=0;
    if(!rc)rc=range_block(left,&prefix,counter++);
    while(!rc&&done<len){
        rc=range_block(right,&prefix,counter++);if(rc)break;
        memcpy(aligned,left,32);memcpy(aligned+32,right,32);
        for(unsigned bit=0;bit<5;++bit){
            unsigned step=1u<<bit;uint8_t mask=(uint8_t)-(int)((shift>>bit)&1);
            for(unsigned j=0;j<64;++j){uint8_t next=j+step<64?aligned[j+step]:0;aligned[j]=(uint8_t)((aligned[j]&~mask)|(next&mask));}
        }
        size_t take=len-done;if(take>32)take=32;memcpy(out+done,aligned,take);done+=take;memcpy(left,right,32);
    }
    if(rc)pqc_secure_clear(out,len);
    pqc_secure_clear(&prefix,sizeof prefix);pqc_secure_clear(left,sizeof left);pqc_secure_clear(right,sizeof right);pqc_secure_clear(aligned,sizeof aligned);return rc?-1:0;
}
