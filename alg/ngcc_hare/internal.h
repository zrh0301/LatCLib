#ifndef PQC_HARE_INTERNAL_H
#define PQC_HARE_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#include "parameters.h"
#include "data_structures.h"
#include "ngcc/xof.h"
#if defined(PQC_NGCC_HARE_PARAM) && PQC_NGCC_HARE_PARAM != 128
#error "Only HARE-128 is integrated"
#endif
#define PQC_HARE_WORKSPACE_WORDS 6388
int pqc_hare_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_hare_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_hare_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_hare_algorithm(void);
int pqc_hare_hash(uint8_t *,size_t,uint8_t,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
int pqc_hare_stream_init(pqc_ngcc_xof *,const uint8_t [16]);
int pqc_hare_sample1(pqc_ngcc_xof *,uint64_t [327],unsigned);
int pqc_hare_sample2(pqc_ngcc_xof *,uint64_t [327],unsigned);
int pqc_hare_uniform(pqc_ngcc_xof *,uint64_t [327]);
void pqc_hare_store(uint8_t *,const uint64_t *,size_t);
void pqc_hare_load(uint64_t *,const uint8_t *,size_t,size_t);
void pqc_hare_ct_encode(uint8_t [4688],const ciphertext_kem_t *);
void pqc_hare_ct_decode(ciphertext_kem_t *,const uint8_t [4688]);
int pqc_hare_pke_keypair(uint8_t [2629],uint8_t [16],const uint8_t [16]);
int pqc_hare_pke_enc(ciphertext_pke_t *,const uint8_t [2629],const uint8_t [16],const uint8_t [16]);
int pqc_hare_pke_dec(uint8_t [16],const uint8_t [16],const ciphertext_pke_t *);
#endif
