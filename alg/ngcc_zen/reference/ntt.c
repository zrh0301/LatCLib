#include "poly/poly16.h"
#include "poly/gf2x.h"
#include "util/secure_clear.h"
/*
Copyright (c) 2026 Yu Zhang.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences  
File Description: Declares the ZEN key-encapsulation mechanism layer for the optimized ZEN-128 instance.
*/
#include "ntt.h"
#include "poly/ring769.h"
#include "util/secure_clear.h"
static const unsigned char layout[128]={21,20,23,22,19,18,16,17,28,29,30,31,26,27,25,24,15,14,12,13,8,9,10,11,1,0,3,2,5,4,7,6,50,51,49,48,54,55,53,52,59,58,56,57,63,62,60,61,41,40,43,42,45,44,47,46,36,37,38,39,34,35,33,32,95,94,92,93,88,89,90,91,81,80,83,82,85,84,87,86,66,67,65,64,70,71,69,68,75,74,72,73,79,78,76,77,121,120,123,122,125,124,127,126,116,117,118,119,114,115,113,112,103,102,100,101,96,97,98,99,110,111,109,108,105,104,107,106};
int16_t pqc_zen_montgomery_reduce(int32_t a){return pqc_q769_montgomery_reduce(a);}
void pqc_zen_poly_ntt(int16_t *a){
 int16_t t[512];pqc_q769_ntt(a);
 for(unsigned j=0;j<128;++j)for(unsigned k=0;k<4;++k)t[4*j+k]=a[4*layout[j]+k];
 for(unsigned i=0;i<512;++i)a[i]=t[i];
 pqc_secure_clear(t,sizeof(t));
}
void pqc_zen_poly_ntt_mq(int16_t *a){pqc_zen_poly_ntt(a);for(unsigned i=0;i<512;++i)a[i]=pqc_q769_canonical(a[i]);}
void pqc_zen_poly_intt(int16_t *a){
 int16_t t[512];for(unsigned j=0;j<128;++j)for(unsigned k=0;k<4;++k)t[4*layout[j]+k]=a[4*j+k];
 pqc_q769_invntt(t);for(unsigned i=0;i<512;++i)a[i]=t[i];pqc_secure_clear(t,sizeof(t));
}
static int16_t zeta(unsigned j){unsigned k=layout[j];return (int16_t)((k&1?-1:1)*pqc_q769_zetas[64+k/2]);}
void pqc_zen_poly_basemul_ntt(int16_t *out,int16_t *a,int16_t *b){for(unsigned j=0;j<128;++j)pqc_q769_basemul(out+4*j,a+4*j,b+4*j,zeta(j));}
void pqc_zen_poly_basemul_ntt_mq(int16_t *out,int16_t *a,int16_t *b){pqc_zen_poly_basemul_ntt(out,a,b);for(unsigned i=0;i<512;++i)out[i]=pqc_q769_canonical(pqc_q769_fqmul(out[i],19));}
int pqc_zen_poly_baseinv_ntt(int16_t *out,int16_t *a){int rc=0;for(unsigned j=0;j<128;++j)rc|=pqc_q769_baseinv(out+4*j,a+4*j,zeta(j));return rc;}
