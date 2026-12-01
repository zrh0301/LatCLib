#ifndef PQC_AFS_KEX_INTERNAL_H
#define PQC_AFS_KEX_INTERNAL_H
#include "core/pqc_post_kex.h"
#include "ngcc/rng.h"
int pqc_afs_keypair_with_rng(uint8_t *pk,size_t pkcap,uint8_t *sk,size_t skcap,
                            pqc_rng_func callback,void *ctx);
int pqc_afs_step_with_rng(void *session,size_t capacity,const uint8_t *input,size_t input_bytes,
                          uint8_t *output,size_t output_capacity,size_t *output_bytes,
                          uint8_t *key,size_t key_capacity,size_t *key_bytes,
                          uint8_t *peer_id,size_t peer_id_capacity,size_t *peer_id_bytes,
                          pqc_rng_func callback,void *ctx);
#endif
