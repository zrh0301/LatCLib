#ifndef PQC_DKEM_INTERNAL_H
#define PQC_DKEM_INTERNAL_H
#include "core/pqc_kem.h"
#include "ngcc/rng.h"
#include "ngcc/xof.h"
#if defined(PQC_NGCC_DKEM_PARAM) && PQC_NGCC_DKEM_PARAM != 128
#error "Only DKEM-128 SM3 is integrated"
#endif
/* Exact lengths and disjoint buffers. Invalid arguments leave outputs unchanged;
 * processing errors clear outputs. Valid-length invalid ciphertext uses the
 * submitted implicit rejection SM3(z||tag), which does not bind the full ct.
 * This profile makes no malicious-public-key contributory guarantee. */
int pqc_dkem_keypair_with_rng(uint8_t*,size_t,uint8_t*,size_t,pqc_rng_func,void*);
int pqc_dkem_encaps_with_rng(uint8_t*,size_t,uint8_t*,size_t,const uint8_t*,size_t,pqc_rng_func,void*);
int pqc_dkem_decaps_checked(uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
const pqc_kem *pqc_ngcc_dkem_algorithm(void);
int pqc_dkem_pke_keypair(uint8_t pk[800],uint8_t sk[768],const uint8_t seed[32]);
int pqc_dkem_pke_enc(uint8_t ct[768],uint8_t ss[32],const uint8_t pk[800],const uint8_t coins[64]);
int pqc_dkem_pke_dec(uint8_t ss[32],const uint8_t ct[768],const uint8_t sk[768]);
void pqc_dkem_signal(uint8_t sig[128],const int16_t k[256],const uint8_t coins[32]);
void pqc_dkem_derive(uint8_t ss[32],const int16_t k[256],const uint8_t sig[128]);
static inline int pqc_dkem_xof(uint8_t *out,size_t n,const uint8_t *in,size_t len)
{
    pqc_ngcc_xof x={0};int rc=pqc_ngcc_xof_init(&x,in,len);
    if(!rc)rc=pqc_ngcc_xof_bytes(&x,out,n);
    pqc_ngcc_xof_clear(&x);return rc?-1:0;
}
#endif
