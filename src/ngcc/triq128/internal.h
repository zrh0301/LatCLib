#ifndef PQC_TRIQ128_INTERNAL_H
#define PQC_TRIQ128_INTERNAL_H
#include "ngcc/triq128.h"
#include "parameters.h"
#include "data_structures.h"
#include "util/secure_clear.h"
typedef struct {
    uint8_t input[129];
    size_t input_len;
    uint64_t offset;
    uint32_t cached;
    unsigned suite;
} pqc_triq128_xof;
int pqc_triq128_xof_init(pqc_triq128_xof*,unsigned,const uint8_t*,size_t,uint8_t);
int pqc_triq128_xof_bytes(pqc_triq128_xof*,uint8_t*,size_t);
int pqc_triq128_hash(unsigned,uint8_t*,size_t,const uint8_t*,size_t,uint8_t);
int pqc_triq128_sample_secret(pqc_triq128_xof*,uint64_t*,unsigned);
int pqc_triq128_sample_fixed(pqc_triq128_xof*,uint64_t*,unsigned);
int pqc_triq128_sample_bd(pqc_triq128_xof*,uint64_t*,unsigned);
int pqc_triq128_pke_keypair(unsigned,uint8_t*,uint8_t*,const uint8_t*);
int pqc_triq128_pke_enc(unsigned,ciphertext_pke_t*,const uint8_t*,const uint8_t*,const uint8_t*);
int pqc_triq128_pke_dec(unsigned,uint8_t*,const uint8_t*,const ciphertext_pke_t*);
void pqc_triq128_ct_encode(uint8_t*,const ciphertext_kem_t*);
void pqc_triq128_ct_decode(ciphertext_kem_t*,const uint8_t*);
/* The codec's byte/word views retain the submission's little-endian layout. */
#endif
