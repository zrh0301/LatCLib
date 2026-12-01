#ifndef PQC_NEV_AKE_INTERNAL_H
#define PQC_NEV_AKE_INTERNAL_H
#include "core/pqc_kex.h"
#include "ngcc/rng.h"

/* Private deterministic entry points, also used for the submitted zero-ID KAT.
 * They do not constitute a public zero-identity protocol. */
int pqc_nev_keypair_with_rng(uint8_t *pk, size_t pkcap, uint8_t *sk, size_t skcap,
                            pqc_rng_func callback, void *ctx);
int pqc_nev_pass1(uint8_t m1[1344], uint8_t ephemeral[2032],
                  const uint8_t peer_pk[672], pqc_ngcc_rng *rng);
int pqc_nev_pass2(uint8_t m2[1344], uint8_t key[16],
                  const uint8_t own_sk[1360], const uint8_t peer_pk[672],
                  const uint8_t m1[1344], const uint8_t idi[16],
                  const uint8_t idj[16], pqc_ngcc_rng *rng);
int pqc_nev_finish(uint8_t key[16], const uint8_t own_sk[1360],
                   const uint8_t ephemeral[2032], const uint8_t m2[1344],
                   const uint8_t idi[16], const uint8_t idj[16]);
int pqc_nev_step_with_rng(void *session, size_t session_capacity,
                         const uint8_t *input, size_t input_bytes,
                         uint8_t *output, size_t output_capacity, size_t *output_bytes,
                         uint8_t *key, size_t key_capacity, size_t *key_bytes,
                         pqc_rng_func callback, void *ctx);
#endif
