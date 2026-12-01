/* CEDRUSC-160f corrected reference. Shared SM3 keeps the submitted domains;
 * Algorithm 17's index parsing is restored. No message-sized allocations. */
#include "hash.h"
#include "utils.h"
#include <string.h>
#define CC_TREE_BITS (SPX_FULL_HEIGHT-SPX_BOTTOM_TREE_HEIGHT)
#define CC_TREE_BYTES ((CC_TREE_BITS+7)/8)
#define CC_ZERO_BYTES ((SPX_FORS_ZERO_LAST_BITS+7)/8)
#define CC_MAX_TRIALS (UINT32_C(1) << (SPX_FORS_ZERO_LAST_BITS+10))
_Static_assert(SPX_N==20 && CC_TREE_BITS==62 && SPX_BOTTOM_TREE_HEIGHT==4,"reviewed160f");
_Static_assert(CC_DIGEST_BYTES==CC_ZERO_BYTES+SPX_FORS_MSG_BYTES+CC_TREE_BYTES+1,"digest layout");
void cc_hash_init(cc_hash *h,cc_operation *op)
{h->op=op;if(!op->failed&&!sm3_init(&h->state))op->failed=1;}
void cc_hash_update(cc_hash *h,const void *p,size_t n)
{if(!h->op->failed&&!sm3_update(&h->state,p,n))h->op->failed=1;}
void cc_hash_final(cc_hash *h,uint8_t out[32])
{
    if(!h->op->failed&&!sm3_final(out,&h->state))h->op->failed=1;
    if(h->op->failed)memset(out,0,32);
    pqc_secure_clear(&h->state,sizeof(h->state));
}
void initialize_hash_function(spx_ctx *ctx){(void)ctx;}
void prf_addr(unsigned char *out,const spx_ctx *ctx,const uint32_t addr[8])
{
    cc_hash h;uint8_t temp[32];cc_hash_init(&h,ctx->op);
    cc_hash_update(&h,ctx->pub_seed,SPX_N);cc_hash_update(&h,addr,SPX_ADDR_BYTES);
    cc_hash_update(&h,ctx->sk_seed,SPX_N);cc_hash_final(&h,temp);
    memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
void gen_message_random(unsigned char *out,const unsigned char *sk_prf,
                         const unsigned char *optrand,const unsigned char *m,
                         unsigned long long n,const spx_ctx *ctx)
{
    cc_hash h;uint8_t temp[32];cc_hash_init(&h,ctx->op);
    cc_hash_update(&h,sk_prf,SPX_N);cc_hash_update(&h,optrand,SPX_N);
    cc_hash_update(&h,m,(size_t)n);cc_hash_final(&h,temp);
    memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
void cc_parse_digest(uint8_t digest[SPX_FORS_MSG_BYTES],uint64_t *tree,
                     uint32_t *leaf,const uint8_t input[CC_DIGEST_BYTES])
{
    memcpy(digest,input+CC_ZERO_BYTES,SPX_FORS_MSG_BYTES);
    *tree=bytes_to_ull(input+CC_ZERO_BYTES+SPX_FORS_MSG_BYTES,CC_TREE_BYTES)&
          (UINT64_MAX>>(64-CC_TREE_BITS));
    *leaf=input[CC_DIGEST_BYTES-1]&((UINT32_C(1)<<SPX_BOTTOM_TREE_HEIGHT)-1);
}
static void counter_digest(uint8_t out[CC_DIGEST_BYTES],const cc_hash *prefix,uint32_t counter)
{
    uint8_t ctr[4],block[32];u32_to_bytes(ctr,counter);
    cc_hash base=*prefix;cc_hash_update(&base,ctr,4);
    for(unsigned i=0;i<2;i++){
        /* sm3_ctx contains only scalars and arrays; the value copy retains no
         * self pointers and cannot alias another operation's mutable state. */
        cc_hash h=base;uint8_t xof_counter[4]={0,0,0,(uint8_t)(i+1)};
        cc_hash_update(&h,xof_counter,4);cc_hash_final(&h,block);
        size_t take=CC_DIGEST_BYTES-32*i;if(take>32)take=32;
        memcpy(out+32*i,block,take);
    }
    pqc_secure_clear(&base,sizeof(base));pqc_secure_clear(block,sizeof(block));
}
int hash_message(unsigned char *digest,uint64_t *tree,uint32_t *leaf,
                  const unsigned char *R,const unsigned char *pk,
                  const unsigned char *m,unsigned long long n,
                  const spx_ctx *ctx,uint32_t *counter)
{
    cc_hash prefix;uint8_t buf[CC_DIGEST_BYTES];int status=-1;
    cc_hash_init(&prefix,ctx->op);cc_hash_update(&prefix,R,SPX_N);
    cc_hash_update(&prefix,pk,SPX_PK_BYTES);cc_hash_update(&prefix,m,(size_t)n);
    if(ctx->op->failed)goto done;
    if(*counter){
        counter_digest(buf,&prefix,*counter);
        if(ctx->op->failed || (bytes_to_ull(buf,CC_ZERO_BYTES)&((1u<<SPX_FORS_ZERO_LAST_BITS)-1)))goto done;
    }else{
        for(*counter=1;*counter<=CC_MAX_TRIALS;(*counter)++){
            counter_digest(buf,&prefix,*counter);
            if(ctx->op->failed)goto done;
            if(!(bytes_to_ull(buf,CC_ZERO_BYTES)&((1u<<SPX_FORS_ZERO_LAST_BITS)-1)))break;
        }
        if(*counter>CC_MAX_TRIALS)goto done;
    }
    cc_parse_digest(digest,tree,leaf,buf);status=0;
done:
    pqc_secure_clear(&prefix,sizeof(prefix));pqc_secure_clear(buf,sizeof(buf));return status;
}
