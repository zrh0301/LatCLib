/*
Copyright (c) 2026 Yu Zhang.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences  
File Description: Declares the ZEN key-encapsulation mechanism layer for the optimized ZEN-128 instance.
*/
#ifndef PQC_ZEN_NTT_H
#define PQC_ZEN_NTT_H
#include <stdint.h>
#define MONT 171
int16_t pqc_zen_montgomery_reduce(int32_t a);
void pqc_zen_poly_ntt(int16_t *a);
void pqc_zen_poly_ntt_mq(int16_t *a);
void pqc_zen_poly_intt(int16_t *a);
void pqc_zen_poly_basemul_ntt(int16_t *r,int16_t *a,int16_t *b);
void pqc_zen_poly_basemul_ntt_mq(int16_t *r,int16_t *a,int16_t *b);
int pqc_zen_poly_baseinv_ntt(int16_t *r,int16_t *a);
#endif
