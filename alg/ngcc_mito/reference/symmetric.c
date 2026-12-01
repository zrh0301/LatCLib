#include "symmetric.h"
#include "parsing.h"
#include "util/secure_clear.h"
#include <string.h>
int xof_init(DRNG_ctx *ctx,const uint8_t *seed,uint32_t n) { return init_random_number(ctx,seed,n); }
int xof_get_bytes(DRNG_ctx *ctx,uint8_t *out,uint32_t n) { return get_random_number(ctx,out,(unsigned long long)n*8); }
int hash_i(uint8_t *out,const uint8_t *seed) { return pseudohash(SEED_BYTES*16,seed,SEED_BYTES*8,out); }
int hash_h(uint8_t *out,const uint8_t pk[PUBLIC_KEY_BYTES]) { return pseudohash(SEED_BYTES*8,pk,PUBLIC_KEY_BYTES*8,out); }
int hash_g(uint8_t *out,const uint8_t h[SEED_BYTES],const uint8_t m[PARAM_K_BYTES],const uint8_t salt[SALT_BYTES]) {
 uint8_t in[SEED_BYTES+PARAM_K_BYTES+SALT_BYTES];
 memcpy(in,h,SEED_BYTES); memcpy(in+SEED_BYTES,m,PARAM_K_BYTES); memcpy(in+SEED_BYTES+PARAM_K_BYTES,salt,SALT_BYTES);
 int rc=pseudohash((SEED_BYTES+SHARED_SECRET_BYTES)*8,in,sizeof(in)*8,out);
 pqc_secure_clear(in,sizeof(in));return rc;
}
int hash_j(uint8_t *out,const uint8_t h[SEED_BYTES],const uint8_t sigma[PARAM_K_BYTES],const ciphertext_kem_t *ct) {
 /* Hash only the serialized ciphertext, never struct padding (kem-23-4). */
 uint8_t in[SEED_BYTES+PARAM_K_BYTES+CIPHERTEXT_BYTES];
 memcpy(in,h,SEED_BYTES);memcpy(in+SEED_BYTES,sigma,PARAM_K_BYTES);
 mito_c_kem_to_string(in+SEED_BYTES+PARAM_K_BYTES,ct);
 int rc=pseudohash(SHARED_SECRET_BYTES*8,in,sizeof(in)*8,out);
 pqc_secure_clear(in,sizeof(in));return rc;
}
