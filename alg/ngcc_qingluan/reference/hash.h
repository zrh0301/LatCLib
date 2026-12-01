#ifndef PQC_QL_HASH_H
#define PQC_QL_HASH_H
#include "params.h"
#include "operation.h"
#include "sym/sm3.h"
#define SM3_DIGEST_SIZE 32
_Static_assert(PARAM_HASH_BYTES==32,"Only the 128-bit submission is enabled");
typedef struct {sm3_ctx shared; ql_operation *op;} hash_ctx_t;
typedef struct {hash_ctx_t absorb; uint8_t key[32],squeeze_buf[32];uint32_t counter;size_t squeeze_pos;ql_operation *op;int exhausted;} xof_ctx_t;
void hash_init(hash_ctx_t *,ql_operation *);
void hash_update(hash_ctx_t *,const uint8_t *,size_t);
void hash_final(hash_ctx_t *,uint8_t *);
void hash_digest(uint8_t *,const uint8_t *,size_t,ql_operation *);
void xof_init(xof_ctx_t *,ql_operation *);
void xof_absorb(xof_ctx_t *,const uint8_t *,size_t);
void xof_finalize(xof_ctx_t *);
void xof_squeeze(xof_ctx_t *,uint8_t *,size_t);
#endif
