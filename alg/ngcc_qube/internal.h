#ifndef PQC_QUBE_INTERNAL_H
#define PQC_QUBE_INTERNAL_H
#include "core/pqc_kem.h"
#include "util/rand.h"
#include <stdint.h>
#if defined(PQC_NGCC_QUBE_PARAM) && PQC_NGCC_QUBE_PARAM != 128
#error "Only QUBE-128 reference is integrated"
#endif
#define PQC_QUBE_N 13109
#define PQC_QUBE_WORDS 205
#define PQC_QUBE_WORKSPACE_WORDS 3908
#define PQC_QUBE_PROPOSALS 256
typedef struct {uint8_t framed[17];uint64_t bit_offset;} pqc_qube_stream;
typedef struct {uint64_t u[205],v[204];uint8_t salt[16];} pqc_qube_ciphertext;
int pqc_qube_keypair_with_rng(uint8_t *,size_t,uint8_t *,size_t,pqc_rng_func,void *);
int pqc_qube_encaps_with_rng(uint8_t *,size_t,uint8_t *,size_t,const uint8_t *,size_t,pqc_rng_func,void *);
int pqc_qube_decaps_checked(uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
const pqc_kem *pqc_ngcc_qube_algorithm(void);
int pqc_qube_hash(uint8_t *,size_t,uint8_t,const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *,size_t);
void pqc_qube_stream_init(pqc_qube_stream *,const uint8_t [16]);
int pqc_qube_sample(pqc_qube_stream *,uint64_t [205],unsigned);
int pqc_qube_public_h(uint64_t [205],uint64_t [205],const uint8_t [16]);
void pqc_qube_store(uint8_t *,const uint64_t *,size_t);
void pqc_qube_load(uint64_t *,const uint8_t *,size_t,size_t);
int pqc_qube_pke_keypair(uint8_t [3294],uint8_t [16],const uint8_t [16]);
int pqc_qube_pke_enc(pqc_qube_ciphertext *,const uint8_t [3294],const uint8_t [16],const uint8_t [16]);
int pqc_qube_pke_dec(uint8_t [16],const uint8_t [16],const pqc_qube_ciphertext *);
void pqc_qube_rs_encode(uint8_t *,const uint8_t *);
int pqc_qube_rs_decode(uint8_t *,const uint8_t *);
int pqc_qube_code_encode(uint64_t [204],const uint8_t [16]);
int pqc_qube_code_decode(uint8_t [16],const uint64_t [204]);
#endif
