#include "operation.h"
#ifndef SPX_HASH_H
#define SPX_HASH_H

#include <stdint.h>
#include "params.h"
#include "sym/sm3.h"
typedef struct {sm3_ctx state;ca_operation *op;} ca_hash;
void ca_hash_init(ca_hash *h,ca_operation *op);
void ca_hash_update(ca_hash *h,const void *p,size_t n);
void ca_hash_final(ca_hash *h,uint8_t out[32]);
#define CA_DIGEST_BYTES 41
void ccalpha_parse_digest(uint8_t digest[SPX_FORS_MSG_BYTES],uint64_t *tree,
                          uint32_t *leaf,const uint8_t input[CA_DIGEST_BYTES]);

void initialize_hash_function(const unsigned char *pub_seed,
                              const unsigned char *sk_seed, ca_operation *op);

void prf_addr(unsigned char *out, const unsigned char *key,
              const uint32_t addr[8], ca_operation *op);

void gen_message_random(unsigned char *R, const unsigned char *sk_seed,
                        const unsigned char *optrand,
                        const unsigned char *m, unsigned long long mlen, ca_operation *op);

void hash_message(unsigned char *digest, uint64_t *tree, uint32_t *leaf_idx,
                  const unsigned char *R, const unsigned char *pk,
                  const unsigned char *m, unsigned long long mlen, ca_operation *op);

#endif
