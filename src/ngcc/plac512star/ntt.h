#ifndef PQC_PLAC_NTT_H
#define PQC_PLAC_NTT_H
#include "poly/ring769.h"
static inline int16_t rl_kem_mod_q(int32_t a) {
    int16_t t=pqc_q769_montgomery_reduce(a*171);
    return (int16_t)(t+((t>>15)&769));
}
#define mq_poly_ntt pqc_q769_ntt1024_raw
#define mq_poly_intt pqc_q769_invntt1024
static inline void mq_poly_pointwise_mul(int16_t *r,const int16_t *a,const int16_t *b) {
    for(unsigned i=0;i<128;++i) {
        int16_t z=pqc_q769_zetas1024(64+i/2);
        if(i&1)z=(int16_t)-z;
        pqc_q769_basemul8(r+8*i,a+8*i,b+8*i,z);
    }
}
#endif
