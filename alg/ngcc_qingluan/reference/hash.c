/* The submitted QingLuan-128 construction over the shared SM3 engine.
 * Operation-local sticky error state cannot be reset by a later hash.
 * Failed XOF requests produce zeros only to terminate bounded protocol work;
 * every top-level operation checks failed before releasing a result. */
#include "hash.h"
#include "utils.h"
#include <string.h>
void hash_init(hash_ctx_t *h,ql_operation *op) {h->op=op;if(!op->failed && !sm3_init(&h->shared))op->failed=1;}
void hash_update(hash_ctx_t *h,const uint8_t *p,size_t n) {if(!h->op->failed && !sm3_update(&h->shared,p,n))h->op->failed=1;}
void hash_final(hash_ctx_t *h,uint8_t *out) {if(!h->op->failed && !sm3_final(out,&h->shared))h->op->failed=1;if(h->op->failed)memset(out,0,32);pqc_secure_clear(&h->shared,sizeof(h->shared));}
void hash_digest(uint8_t *out,const uint8_t *p,size_t n,ql_operation *op) {hash_ctx_t h;hash_init(&h,op);hash_update(&h,p,n);hash_final(&h,out);}
void xof_init(xof_ctx_t *x,ql_operation *op) {memset(x,0,sizeof(*x));x->op=op;hash_init(&x->absorb,op);x->squeeze_pos=32;}
void xof_absorb(xof_ctx_t *x,const uint8_t *p,size_t n){hash_update(&x->absorb,p,n);}
void xof_finalize(xof_ctx_t *x){hash_final(&x->absorb,x->key);x->counter=0;x->squeeze_pos=32;}
void xof_squeeze(xof_ctx_t *x,uint8_t *out,size_t n)
{
    while(n) {
        if(x->op->failed){memset(out,0,n);return;}
        if(x->squeeze_pos==32){
            uint8_t in[36];
            if(x->exhausted){x->op->failed=1;memset(out,0,n);return;}
            memcpy(in,x->key,32);
            for(unsigned i=0;i<4;i++)in[32+i]=(uint8_t)(x->counter>>(24-8*i));
            if(x->counter==UINT32_MAX)x->exhausted=1;else x->counter++;
            hash_digest(x->squeeze_buf,in,sizeof(in),x->op);
            pqc_secure_clear(in,sizeof(in));x->squeeze_pos=0;
        }
        size_t take=32-x->squeeze_pos;if(take>n)take=n;
        memcpy(out,x->squeeze_buf+x->squeeze_pos,take);out+=take;n-=take;x->squeeze_pos+=take;
    }
}
