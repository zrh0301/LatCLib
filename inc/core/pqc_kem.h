#ifndef PQC_KEM_H
#define PQC_KEM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* KEM algorithms share this key-encapsulation interface. The ciphertext and
 * shared secret are separate buffers, unlike the signed-message API. All
 * buffers must be disjoint and sized using these lengths. Every function
 * returns 0 on success and nonzero on failure; on failure the outputs are not
 * meaningful. These descriptors use the system RNG. */
typedef struct pqc_kem {
 const char *name;
 size_t public_key_bytes, secret_key_bytes, ciphertext_bytes, shared_secret_bytes;
 int (*keypair)(uint8_t *,uint8_t *);
 int (*encaps)(uint8_t *,uint8_t *,const uint8_t *);
 int (*decaps)(uint8_t *,const uint8_t *,const uint8_t *);
} pqc_kem;
const pqc_kem *pqc_ngcc_aigis_algorithm(void);
const pqc_kem *pqc_ngcc_bwkem_algorithm(void);
const pqc_kem *pqc_ngcc_frost_algorithm(void);
const pqc_kem *pqc_ngcc_ntre_algorithm(void);
const pqc_kem *pqc_ngcc_scloud_algorithm(void);
const pqc_kem *pqc_ngcc_dtrulight_algorithm(void);
const pqc_kem *pqc_ngcc_mito_algorithm(void);
const pqc_kem *pqc_ngcc_flit_algorithm(void);
const pqc_kem *pqc_ngcc_polarlac_algorithm(void);
const pqc_kem *pqc_ngcc_weaver_algorithm(void);
const pqc_kem *pqc_ngcc_dkem_algorithm(void);
const pqc_kem *pqc_ngcc_oaep_algorithm(void);
const pqc_kem *pqc_ngcc_scabbard_algorithm(void);
const pqc_kem *pqc_ngcc_qube_algorithm(void);
const pqc_kem *pqc_ngcc_triq_kem_algorithm(void);
const pqc_kem *pqc_ngcc_hare_algorithm(void);
const pqc_kem *pqc_ngcc_rudraksh_algorithm(void);
const pqc_kem *pqc_ngcc_viper_algorithm(void);
const pqc_kem *pqc_ngcc_ctl_algorithm(void);
const pqc_kem *pqc_ngcc_nev_algorithm(void);
const pqc_kem *pqc_ngcc_lore_algorithm(void);
const pqc_kem *pqc_ngcc_compass_algorithm(void);
const pqc_kem *pqc_ngcc_zen_algorithm(void);
#ifdef __cplusplus
}
#endif
#endif
