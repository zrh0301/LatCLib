#include "util/secure_clear.h"
#include "namespace.h"
/*
Copyright (c) 2026 Ying Liu.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences
File Description: Implements the MLWE-style POLARLAC public-key encryption layer for the optimized POLARLAC-512 instance.
*/

#include <stdint.h>
#include <string.h>

#include "params.h"
#include "sample.h"
#include "ntt.h"
#include "fft.h"
#include "symmetric.h"
#include "poly.h"
#include "pke.h"

#define POLY_NTT_BYTES (RL_KEM_N * sizeof(int16_t))

/* Exactly 256 seed/nonce candidates are tested. Select the first four in
 * nonce order with fixed memory accesses. Exhaustion returns an operational
 * error rather than looping through the one-byte nonce space indefinitely. */
int pqc_plac_sample_screened_pair(polarlac_polyvec *first,polarlac_polyvec *second,
                                  const uint8_t *seed,uint8_t *next_nonce) {
    polarlac_poly candidate;unsigned found=0;uint32_t next=0;int rc=-1;
    memset(first,0,sizeof(*first));memset(second,0,sizeof(*second));
    for(unsigned nonce=0;nonce<256;++nonce) {
        if(poly_generate_tenary(candidate.coeffs,seed,(uint8_t)nonce))goto cleanup;
        unsigned ok=(unsigned)fft_within_bound_int16(candidate.coeffs,4096);
        unsigned take=ok&(unsigned)(found<4);
        for(unsigned slot=0;slot<4;++slot) {
            uint16_t mask=(uint16_t)(0u-(take&(unsigned)(found==slot)));
            polarlac_poly *dest=slot<2?&first->vec[slot]:&second->vec[slot-2];
            for(unsigned i=0;i<1024;++i)dest->coeffs[i]=(int16_t)((uint16_t)dest->coeffs[i]^(((uint16_t)dest->coeffs[i]^(uint16_t)candidate.coeffs[i])&mask));
        }
        uint32_t mask=0u-(take&(unsigned)(found==3));next=(next&~mask)|((nonce+1)&mask);
        found+=take;
    }
    *next_nonce=(uint8_t)next;rc=found==4?0:-1;
cleanup:
    pqc_secure_clear(&candidate,sizeof candidate);return rc;
}

static inline void poly_zero(polarlac_poly *poly)
{
    memset(poly->coeffs, 0, sizeof(poly->coeffs));
}

static inline void poly_ntt_from(polarlac_poly *dst, const polarlac_poly *src)
{
    *dst = *src;
    mq_poly_ntt(dst->coeffs);
}

static inline void polyvec_ntt_from(polarlac_polyvec *dst, const polarlac_polyvec *src)
{
    for (int k = 0; k < RL_KEM_K; k++) {
        poly_ntt_from(&dst->vec[k], &src->vec[k]);
    }
}

//output [0,Q)
static inline void poly_accumulate_ntt_product(polarlac_poly *acc, const polarlac_poly *a_ntt, const polarlac_poly *b_ntt)
{
    polarlac_poly prod;

    mq_poly_pointwise_mul(prod.coeffs, (int16_t *)a_ntt->coeffs, (int16_t *)b_ntt->coeffs); //[-kQ,pQ)
    for (int i = 0; i < RL_KEM_N; i++) {
        acc->coeffs[i] = rl_kem_mod_q((int32_t)acc->coeffs[i] + prod.coeffs[i]); // [0,Q)
    }
    pqc_secure_clear(&prod,sizeof prod);
}

static inline void poly_intt_to_coeff(polarlac_poly *poly)
{
    mq_poly_intt(poly->coeffs);
}

static inline void serialize_polyvec_ntt(uint8_t *dst, const polarlac_polyvec *vec)
{
    for (int k = 0; k < RL_KEM_K; k++) {
        for(unsigned i=0;i<RL_KEM_N;++i){uint16_t v=(uint16_t)vec->vec[k].coeffs[i];dst[k*POLY_NTT_BYTES+2*i]=(uint8_t)v;dst[k*POLY_NTT_BYTES+2*i+1]=(uint8_t)(v>>8);}
    }
}

static inline void deserialize_polyvec_ntt(polarlac_polyvec *vec, const uint8_t *src)
{
    for (int k = 0; k < RL_KEM_K; k++) {
        for(unsigned i=0;i<RL_KEM_N;++i)vec->vec[k].coeffs[i]=(int16_t)((uint16_t)src[k*POLY_NTT_BYTES+2*i]|((uint16_t)src[k*POLY_NTT_BYTES+2*i+1]<<8));
    }
}

int PKE_KeyGen(uint8_t *pk, uint8_t *sk, const uint8_t *seed)
{
    uint8_t expanded[PKE_EXPANDED_SEED_BYTES];
    uint8_t seed_se[KEM_SEED_LEN_BYTES];
    polarlac_polymat a_ntt;
    polarlac_polyvec s;
    polarlac_polyvec e;
    polarlac_polyvec s_ntt;
    polarlac_polyvec e_ntt;
    polarlac_polyvec b_ntt;
    uint8_t nonce = 0;
    int rc=-1;

    if (pk == NULL || sk == NULL || seed == NULL) {
        return -1;
    }

    if(bit_xof(PKE_EXPANDED_SEED_BYTES * 8ULL, seed, KEM_SEED_LEN_BYTES * 8ULL, expanded))goto cleanup;
    memcpy(pk, expanded, PK_SEED_LEN_BYTES);
    memcpy(seed_se, expanded + PK_SEED_LEN_BYTES, KEM_SEED_LEN_BYTES);

    if(poly_generate_uniformQ(&a_ntt, pk, 0))goto cleanup;

    if(pqc_plac_sample_screened_pair(&s,&e,seed_se,&nonce))goto cleanup;
    polyvec_ntt_from(&s_ntt, &s);
    polyvec_ntt_from(&e_ntt, &e);

    for (int i = 0; i < RL_KEM_K; i++) {
        poly_zero(&b_ntt.vec[i]);
        for (int j = 0; j < RL_KEM_K; j++) {
            poly_accumulate_ntt_product(&b_ntt.vec[i], &a_ntt.row[i].vec[j], &s_ntt.vec[j]); //[0,Q)
        }
        for (int t = 0; t < RL_KEM_N; t++) {
            b_ntt.vec[i].coeffs[t] = rl_kem_mod_q((int32_t)b_ntt.vec[i].coeffs[t] + e_ntt.vec[i].coeffs[t]);

            // b_ntt.vec[i].coeffs[t] = b_ntt.vec[i].coeffs[t] + e_ntt.vec[i].coeffs[t] - RL_KEM_Q;
            // b_ntt.vec[i].coeffs[t] += (b_ntt.vec[i].coeffs[t] >> 15) & RL_KEM_Q;
        }
    }

    polyvec_compress(pk + PK_SEED_LEN_BYTES, &b_ntt);
    serialize_polyvec_ntt(sk, &s_ntt);

    rc=0;
cleanup:
    pqc_secure_clear(expanded,sizeof expanded);pqc_secure_clear(seed_se,sizeof seed_se);
    pqc_secure_clear(&s,sizeof s);pqc_secure_clear(&e,sizeof e);pqc_secure_clear(&s_ntt,sizeof s_ntt);pqc_secure_clear(&e_ntt,sizeof e_ntt);
    return rc;
}

int PKE_Encrypt(uint8_t *c, const uint8_t *pk, const uint8_t *m, const uint8_t *seed)
{
    uint8_t com_c2[RL_KEM_Lv];
    uint8_t hatm[RL_KEM_Lv];
    polarlac_polymat a_t_ntt;
    polarlac_polyvec b_ntt;
    polarlac_polyvec r;
    polarlac_polyvec r_ntt;
    polarlac_polyvec e1;
    polarlac_polyvec e1_ntt;
    polarlac_poly e2;
    polarlac_polyvec u;
    polarlac_poly v;
    uint8_t nonce = 0;
    int rc=-1;

    if (c == NULL || pk == NULL || m == NULL || seed == NULL) {
        return -1;
    }

    polyvec_decompress(&b_ntt, pk + PK_SEED_LEN_BYTES);
    if(poly_generate_uniformQ(&a_t_ntt, pk, 1))goto cleanup;
    Encode_m(hatm, (uint8_t *)m);

    if(pqc_plac_sample_screened_pair(&r,&e1,seed,&nonce)||poly_generate_tenary(e2.coeffs,seed,nonce))goto cleanup;
    polyvec_ntt_from(&r_ntt, &r);
    polyvec_ntt_from(&e1_ntt, &e1);

    for (int i = 0; i < RL_KEM_K; i++) {
        poly_zero(&u.vec[i]);
        for (int j = 0; j < RL_KEM_K; j++) {
            poly_accumulate_ntt_product(&u.vec[i], &a_t_ntt.row[i].vec[j], &r_ntt.vec[j]);
        }
        for (int t = 0; t < RL_KEM_N; t++) {
            u.vec[i].coeffs[t] = rl_kem_mod_q((int32_t)u.vec[i].coeffs[t] + e1_ntt.vec[i].coeffs[t]);

            // u.vec[i].coeffs[t] = u.vec[i].coeffs[t] + e1_ntt.vec[i].coeffs[t] - RL_KEM_Q;
            // u.vec[i].coeffs[t] += (u.vec[i].coeffs[t] >> 15) & RL_KEM_Q;
        }
    }

    poly_zero(&v);
    for (int i = 0; i < RL_KEM_K; i++) {
        poly_accumulate_ntt_product(&v, &b_ntt.vec[i], &r_ntt.vec[i]);  // [0,Q)
    }
    poly_intt_to_coeff(&v);
    for (int i = 0; i < RL_KEM_N; i++) {
        v.coeffs[i] = rl_kem_mod_q((int32_t)v.coeffs[i] + e2.coeffs[i]);
    }
    for (int i = 0; i < RL_KEM_Lv; i++) {
        // v.coeffs[i] = rl_kem_mod_q((int32_t)v.coeffs[i] + (RATIO * (int16_t)hatm[i]));
        v.coeffs[i] = v.coeffs[i] + (RATIO * (int16_t)hatm[i]) - RL_KEM_Q;
        v.coeffs[i] += (v.coeffs[i] >> 15) & RL_KEM_Q;
    }

    (void)polyvec_compress(c, &u);
    poly_compress_c2(com_c2, v.coeffs, D_C2_BITS);
    pack_c2_dbit(c + C1_LEN_BYTES, com_c2);
    rc=0;
cleanup:
    pqc_secure_clear(hatm,sizeof hatm);pqc_secure_clear(&r,sizeof r);pqc_secure_clear(&r_ntt,sizeof r_ntt);
    pqc_secure_clear(&e1,sizeof e1);pqc_secure_clear(&e1_ntt,sizeof e1_ntt);pqc_secure_clear(&e2,sizeof e2);pqc_secure_clear(&v,sizeof v);
    return rc;
}

void PKE_Decrypt(uint8_t *m, const uint8_t *c, const uint8_t *sk)
{
    polarlac_polyvec u;
    polarlac_polyvec s_ntt;
    polarlac_poly su;
    polarlac_poly v;
    int16_t hatm[RL_KEM_Lv];
    uint8_t com_c2[RL_KEM_Lv];

    if (m == NULL || c == NULL || sk == NULL) {
        return;
    }

    polyvec_decompress(&u, c);
    unpack_c2_dbit(com_c2, c + C1_LEN_BYTES);
    poly_decompress_c2(v.coeffs, com_c2, D_C2_BITS);
    deserialize_polyvec_ntt(&s_ntt, sk);

    poly_zero(&su);
    for (int i = 0; i < RL_KEM_K; i++) {
        poly_accumulate_ntt_product(&su, &u.vec[i], &s_ntt.vec[i]);
    }
    poly_intt_to_coeff(&su);

    for (int i = 0; i < RL_KEM_Lv; i++) {
        int16_t su_i = rl_kem_mod_q(su.coeffs[i]);
        hatm[i] = v.coeffs[i] - su_i;
        hatm[i] += (hatm[i] >> 15) & RL_KEM_Q;
    }

    Decode_m(m, hatm);
    pqc_secure_clear(&s_ntt,sizeof s_ntt);pqc_secure_clear(&su,sizeof su);pqc_secure_clear(hatm,sizeof hatm);
}
