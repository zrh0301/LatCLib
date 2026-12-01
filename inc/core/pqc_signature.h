#ifndef PQC_SIGNATURE_H
#define PQC_SIGNATURE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Signature algorithms share this signed-message interface. Each format stays
 * algorithm-specific. Buffers must be disjoint and sized using these lengths.
 * signature_bytes is the maximum signature size; sign reports the actual
 * signed-message length, including the message, through its length argument.
 * sign/open return 0 on success and nonzero on failure. open's output capacity
 * must be at least signed_length. Output is not authenticated on failure.
 * These descriptors use the system RNG. */
typedef struct pqc_signature {
 const char *name;
 size_t public_key_bytes, secret_key_bytes, signature_bytes;
 int (*keypair)(uint8_t *,uint8_t *);
 int (*sign)(uint8_t *,size_t *,const uint8_t *,size_t,const uint8_t *);
 int (*open)(uint8_t *,size_t *,const uint8_t *,size_t,const uint8_t *);
} pqc_signature;
const pqc_signature *pqc_snova_r2_algorithm(void);
const pqc_signature *pqc_snova_r3_algorithm(void);
const pqc_signature *pqc_mayo_algorithm(void);
const pqc_signature *pqc_mqom_algorithm(void);
const pqc_signature *pqc_ngcc_dove_algorithm(void);
const pqc_signature *pqc_ngcc_vdoo_algorithm(void);
const pqc_signature *pqc_ngcc_flextree_algorithm(void);
const pqc_signature *pqc_ngcc_octarine_algorithm(void);
const pqc_signature *pqc_ngcc_phoenix_algorithm(void);
const pqc_signature *pqc_ngcc_greatwall_algorithm(void);
const pqc_signature *pqc_ngcc_galas_algorithm(void);
const pqc_signature *pqc_ngcc_chinith_algorithm(void);
const pqc_signature *pqc_ngcc_cedrus_alpha_algorithm(void);
const pqc_signature *pqc_ngcc_cedrus_c_algorithm(void);
const pqc_signature *pqc_ngcc_compass_sig_algorithm(void);
const pqc_signature *pqc_ngcc_qingluan_algorithm(void);
const pqc_signature *pqc_ngcc_aigis_sig_algorithm(void);
const pqc_signature *pqc_ngcc_tsuov_algorithm(void);
#ifdef __cplusplus
}
#endif
#endif
