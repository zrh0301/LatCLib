/* Exact submitted byte-oriented SM3 counter domains, evaluated lazily over
 * the shared SM3 engine. The original expanding heap buffers are unnecessary.
 * Squeeze continues at its current position when crossing a block boundary.
 * Failed outputs are zero only to finish bounded samplers; op->failed is sticky
 * and checked by every public operation before releasing a result. */
#include "symmetric.h"
#include "sym/sm3.h"
#include <string.h>
static void counter_hash(uint8_t out[32],const uint8_t *p,size_t n,
                         uint32_t counter,int stream_tail,cs_operation *op)
{
    sm3_ctx h;
    uint8_t ctr[4]={(uint8_t)(counter>>24),(uint8_t)(counter>>16),
                    (uint8_t)(counter>>8),(uint8_t)counter};
    static const uint8_t one[4]={0,0,0,1};
    if(!op->failed && (!sm3_init(&h) || !sm3_update(&h,p,n) ||
       !sm3_update(&h,ctr,4) || (stream_tail && !sm3_update(&h,one,4)) ||
       !sm3_final(out,&h)))op->failed=1;
    if(op->failed)memset(out,0,32);
    pqc_secure_clear(&h,sizeof(h));
}
void state_cleanup(keccak_state *s){pqc_secure_clear(s,sizeof(*s));}
void shake128_init(keccak_state *s,cs_operation *op)
{
    memset(s,0,sizeof(*s));s->op=op;s->squeeze_pos=32;s->counter=1;
}
void shake128_absorb(keccak_state *s,const uint8_t *p,size_t n)
{
    if(s->finalized || (!p && n)){s->op->failed=1;return;}
    while(n && !s->op->failed){
        /* Compression occurs only when another byte follows the full block,
         * exactly as in the submitted wrapper (including multi-call absorb). */
        if(s->absorb_len==sizeof(s->absorb_buf)){
            uint8_t t[32];counter_hash(t,s->absorb_buf,s->absorb_len,1,0,s->op);
            memcpy(s->absorb_buf,t,32);s->absorb_len=32;pqc_secure_clear(t,sizeof(t));
        }
        size_t take=sizeof(s->absorb_buf)-s->absorb_len;if(take>n)take=n;
        memcpy(s->absorb_buf+s->absorb_len,p,take);s->absorb_len+=take;p+=take;n-=take;
    }
}
void shake128_finalize(keccak_state *s){s->finalized=1;}
void shake128_squeeze(uint8_t *out,size_t n,keccak_state *s)
{
    if(!s->finalized)s->op->failed=1;
    while(n){
        if(s->op->failed){memset(out,0,n);return;}
        if(s->squeeze_pos==32){
            if(s->exhausted){s->op->failed=1;memset(out,0,n);return;}
            /* Stream wrappers pre-generated 2048/1024 bytes, then used the
             * distinct seed||counter||1 domain. Preserve that rare tail. */
            counter_hash(s->squeeze_buf,s->absorb_buf,s->absorb_len,s->counter,
                         s->stream_blocks && s->counter>s->stream_blocks,s->op);
            if(s->counter==UINT32_MAX)s->exhausted=1;else s->counter++;
            s->squeeze_pos=0;
        }
        size_t take=32-s->squeeze_pos;if(take>n)take=n;
        memcpy(out,s->squeeze_buf+s->squeeze_pos,take);out+=take;n-=take;s->squeeze_pos+=take;
    }
}
void shake128_squeezeblocks(uint8_t *out,size_t blocks,keccak_state *s)
{
    if(blocks>SIZE_MAX/SHAKE128_RATE){s->op->failed=1;return;}
    shake128_squeeze(out,blocks*SHAKE128_RATE,s);
}
void shake128_absorb_once(keccak_state *s,const uint8_t *p,size_t n,cs_operation *op)
{shake128_init(s,op);shake128_absorb(s,p,n);shake128_finalize(s);}
void shake256_init(keccak_state *s,cs_operation *op){shake128_init(s,op);}
void shake256_absorb(keccak_state *s,const uint8_t *p,size_t n){shake128_absorb(s,p,n);}
void shake256_finalize(keccak_state *s){shake128_finalize(s);}
void shake256_squeeze(uint8_t *out,size_t n,keccak_state *s){shake128_squeeze(out,n,s);}
void shake256_squeezeblocks(uint8_t *out,size_t blocks,keccak_state *s)
{
    if(blocks>SIZE_MAX/SHAKE256_RATE){s->op->failed=1;return;}
    shake128_squeeze(out,blocks*SHAKE256_RATE,s);
}
void shake256_absorb_once(keccak_state *s,const uint8_t *p,size_t n,cs_operation *op)
{shake128_absorb_once(s,p,n,op);}
void shake128(uint8_t *out,size_t n,const uint8_t *p,size_t len,cs_operation *op)
{keccak_state s;shake128_absorb_once(&s,p,len,op);shake128_squeeze(out,n,&s);state_cleanup(&s);}
void shake256(uint8_t *out,size_t n,const uint8_t *p,size_t len,cs_operation *op)
{shake128(out,n,p,len,op);}
static void stream_init(keccak_state *s,const uint8_t *seed,size_t n,uint16_t nonce,
                        uint32_t initial_blocks,cs_operation *op)
{
    uint8_t t[2]={(uint8_t)nonce,(uint8_t)(nonce>>8)};
    shake128_init(s,op);shake128_absorb(s,seed,n);shake128_absorb(s,t,2);
    shake128_finalize(s);s->stream_blocks=initial_blocks;
}
void COMPASS_SIG_shake128_stream_init(keccak_state *s,const uint8_t seed[SEEDBYTES],uint16_t nonce,cs_operation *op)
{stream_init(s,seed,SEEDBYTES,nonce,64,op);}
void COMPASS_SIG_shake256_stream_init(keccak_state *s,const uint8_t seed[CRHBYTES],uint16_t nonce,cs_operation *op)
{stream_init(s,seed,CRHBYTES,nonce,32,op);}
