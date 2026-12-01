#ifndef PQC_NGCC_BW128_H
#define PQC_NGCC_BW128_H
#include <stdint.h>

/* Shared BW-C128 / AFS-C128 primitive layer. All arrays have the exact fixed
 * sizes below and must be disjoint. Operational failure returns -1; primitive
 * outputs may be partial on failure, so adapters stage their outputs.
 * Existing pqc_bwkem_* symbols are retained when moving this code to core.
 * Invalid fixed-size ciphertexts use the original implicit-rejection key.
 */
enum { PQC_BW128_PK_BYTES=784, PQC_BW128_SK_BYTES=1585,
       PQC_BW128_CT_BYTES=768, PQC_BW128_SS_BYTES=16 };
int pqc_bwkem_keypair_derand(uint8_t *pk,uint8_t *sk,const uint8_t *coins32);
int pqc_bwkem_enc_derand(uint8_t *ct,uint8_t *ss,const uint8_t *pk,const uint8_t *coins16);
int pqc_bwkem_dec(uint8_t *ss,const uint8_t *ct,const uint8_t *sk);

/* AFS EKeyGen/CombK/ExtractPK use the static public matrix seed unchanged.
 * No randomness is generated here. The session must supply a fresh seed16.
 * composite outputs cpk784/csk1585; extract outputs the recovered static pk.
 */
int pqc_bw128_composite(uint8_t *cpk,uint8_t *csk,const uint8_t *static_sk,const uint8_t *seed16);
int pqc_bw128_extract(uint8_t *static_pk,const uint8_t *cpk,const uint8_t *seed16);
int pqc_bw128_public_canonical(const uint8_t *pk);
int pqc_bw128_secret_canonical(const uint8_t *sk);
#endif
