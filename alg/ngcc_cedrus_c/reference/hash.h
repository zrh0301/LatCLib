#ifndef SPX_HASH_H
#define SPX_HASH_H

#include <stdint.h>
#include "context.h"
#include "sym/sm3.h"

typedef struct {sm3_ctx state;cc_operation *op;} cc_hash;
void cc_hash_init(cc_hash *h,cc_operation *op);
void cc_hash_update(cc_hash *h,const void *p,size_t n);
void cc_hash_final(cc_hash *h,uint8_t out[32]);
/* Corrected Algorithm 17 digest layout for the selected 160f parameters. */
#define CC_DIGEST_BYTES 38
void cc_parse_digest(uint8_t digest[SPX_FORS_MSG_BYTES],uint64_t *tree,
                     uint32_t *leaf,const uint8_t input[CC_DIGEST_BYTES]);

void initialize_hash_function(spx_ctx *ctx);

void prf_addr(unsigned char *out, const spx_ctx *ctx,
              const uint32_t addr[8]);

void gen_message_random(unsigned char *R, const unsigned char *sk_prf,
                        const unsigned char *optrand,
                        const unsigned char *m, unsigned long long mlen,
                        const spx_ctx *ctx);

int hash_message(unsigned char *digest, uint64_t *tree, uint32_t *leaf_idx,
                  const unsigned char *R, const unsigned char *pk,
                  const unsigned char *m, unsigned long long mlen,
                  const spx_ctx *ctx, uint32_t *counter);

#endif
