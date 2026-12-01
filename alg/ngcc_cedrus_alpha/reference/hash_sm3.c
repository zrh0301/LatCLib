/* Submitted hash domains over shared SM3; operation-local failure state. */
#include "hash.h"
#include "utils.h"
#include <string.h>
_Static_assert(SPX_N==20&&SPX_FORS_MSG_BYTES==32&&SPX_FULL_HEIGHT-SPX_BOTTOM_TREE_HEIGHT==62,"reviewed160f");
void ca_hash_init(ca_hash *h,ca_operation *op)
{h->op=op;if(!op->failed&&!sm3_init(&h->state))op->failed=1;}
void ca_hash_update(ca_hash *h,const void *p,size_t n)
{if(!h->op->failed&&!sm3_update(&h->state,p,n))h->op->failed=1;}
void ca_hash_final(ca_hash *h,uint8_t out[32])
{
    if(!h->op->failed&&!sm3_final(out,&h->state))h->op->failed=1;
    if(h->op->failed)memset(out,0,32);
    pqc_secure_clear(&h->state,sizeof(h->state));
}
void initialize_hash_function(const unsigned char *pub_seed,const unsigned char *sk_seed,ca_operation *op)
{(void)pub_seed;(void)sk_seed;(void)op;}
void prf_addr(unsigned char *out,const unsigned char *key,const uint32_t addr[8],ca_operation *op)
{
    ca_hash h;uint8_t temp[32];ca_hash_init(&h,op);
    ca_hash_update(&h,key,SPX_N);ca_hash_update(&h,addr,SPX_ADDR_BYTES);
    ca_hash_final(&h,temp);memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
void gen_message_random(unsigned char *out,const unsigned char *sk_prf,
                         const unsigned char *optrand,const unsigned char *m,
                         unsigned long long n,ca_operation *op)
{
    ca_hash h;uint8_t temp[32];ca_hash_init(&h,op);
    ca_hash_update(&h,sk_prf,SPX_N);ca_hash_update(&h,optrand,SPX_N);
    ca_hash_update(&h,m,(size_t)n);ca_hash_final(&h,temp);
    memcpy(out,temp,SPX_N);pqc_secure_clear(temp,sizeof(temp));
}
void ccalpha_parse_digest(uint8_t digest[SPX_FORS_MSG_BYTES],uint64_t *tree,
                          uint32_t *leaf,const uint8_t input[CA_DIGEST_BYTES])
{
    memcpy(digest,input,SPX_FORS_MSG_BYTES);
    *tree=bytes_to_ull(input+SPX_FORS_MSG_BYTES,8)&(UINT64_MAX>>2);
    *leaf=input[CA_DIGEST_BYTES-1]&15u;
}
void hash_message(unsigned char *digest,uint64_t *tree,uint32_t *leaf,
                   const unsigned char *R,const unsigned char *pk,
                   const unsigned char *m,unsigned long long n,ca_operation *op)
{
    ca_hash prefix;uint8_t buf[CA_DIGEST_BYTES]={0},block[32];
    ca_hash_init(&prefix,op);ca_hash_update(&prefix,R,SPX_N);
    ca_hash_update(&prefix,pk,SPX_PK_BYTES);ca_hash_update(&prefix,m,(size_t)n);
    if(!op->failed)for(unsigned i=0;i<2;i++){
        ca_hash h=prefix;uint8_t counter[4]={0,0,0,(uint8_t)(i+1)};
        ca_hash_update(&h,counter,4);ca_hash_final(&h,block);
        size_t take=CA_DIGEST_BYTES-32*i;if(take>32)take=32;
        memcpy(buf+32*i,block,take);
    }
    ccalpha_parse_digest(digest,tree,leaf,buf);
    pqc_secure_clear(&prefix,sizeof(prefix));pqc_secure_clear(buf,sizeof(buf));pqc_secure_clear(block,sizeof(block));
}
