#ifndef PQC_WEAVER_INTERNAL_H
#define PQC_WEAVER_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/rng.h"
#include "ngcc/xof.h"
#if defined(PQC_NGCC_WEAVER_PARAM) && PQC_NGCC_WEAVER_PARAM != 128
#error "Only WeaverKEM-128-fixed is integrated"
#endif
/* Fixed profile: half modulus1664; independent per-coefficient lift streams.
 * Exact disjoint buffers. Invalid arguments leave outputs unchanged;
 * processing failures clear outputs. Malformed ciphertext implicit rejection
 * returns0 with pseudoXOF(z32||ct)[0:16]. The adaptive-offset proof gap remains. */
int pqc_weaver_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
int pqc_weaver_encaps_with_rng(uint8_t*,size_t,uint8_t*,size_t,const uint8_t*,size_t,pqc_rng_func,void*);
int pqc_weaver_decaps_checked(uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
const pqc_kem *pqc_ngcc_weaver_algorithm(void);
int pqc_weaver_pke_keypair(uint8_t pk[752],uint8_t sk[960],const uint8_t seed[32]);
int pqc_weaver_pke_enc(uint8_t ct[816],const uint8_t msg[16],const uint8_t pk[752],const uint8_t coins[32]);
/* PKE decode returns1 for uncorrectable BCH; outputs a deterministic message.
 * Caller must still reencrypt and select the implicit rejection key. */
int pqc_weaver_pke_dec(uint8_t msg[16],const uint8_t ct[816],const uint8_t sk[960]);
int pqc_weaver_encode(int16_t out[128],const uint8_t msg[16]);
int pqc_weaver_decode(uint8_t msg[16],const int16_t input[128]);
int pqc_weaver_lift(int16_t out[128],const int16_t buckets[128],const uint8_t lift_seed[32],unsigned first_index);
static inline int pqc_weaver_xof(uint8_t *out,size_t n,const uint8_t *in,size_t len)
{
    pqc_ngcc_xof x={0};int rc=pqc_ngcc_xof_init(&x,in,len);
    if(!rc)rc=pqc_ngcc_xof_bytes(&x,out,n);
    pqc_ngcc_xof_clear(&x);return rc?-1:0;
}
#endif
