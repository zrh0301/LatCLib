/* Fixed-degree adapters for CTL-257-512. R=2^32; zero is represented by q.
 * All calls use degree 512. Shared transforms own the mathematical kernels. */
#include "poly/ring257.h"
#include "poly/ring769.h"
#include "util/secure_clear.h"
#include <string.h>
#if Q == 257
#define CTL_R32 1
#define CTL_R32_INV 1
#elif Q == 769
#define CTL_R32 19
#define CTL_R32_INV 81
#else
#error unsupported CTL modulus
#endif
static inline uint16_t canonical(int64_t x)
{ x%=Q;x+=(x>>63)&Q;return (uint16_t)x; }
static inline uint16_t represented(int64_t x)
{ uint16_t t=canonical(x);return (uint16_t)(t+(Q&-(int)(t==0))); }
static inline uint32_t mq_tomonty(uint32_t x)
{ return represented((int64_t)x*CTL_R32); }
static inline uint32_t mq_set(int32_t x)
{ return represented((int64_t)x*CTL_R32); }
static inline uint32_t mq_montyred(uint32_t x)
{ return represented((int64_t)x*CTL_R32_INV); }
static inline uint32_t mq_unorm(uint32_t x)
{ return canonical((int64_t)x*CTL_R32_INV); }
static inline int32_t mq_snorm(uint32_t x)
{ int32_t t=(int32_t)mq_unorm(x);return t-(Q&-((t>(Q/2)))); }
#if Q == 769
/* Original root is 343=7^3; the shared DTRU transform uses root 7. */
static unsigned reverse7(unsigned x)
{ unsigned y=0;for(unsigned i=0;i<7;++i){y=(y<<1)|(x&1);x>>=1;}return y; }
static unsigned lane_map(unsigned lane)
{ return reverse7((((2*reverse7(lane)+1)*3)&255)>>1); }
#endif
static inline void NTT(uint16_t *d,const uint16_t *a,unsigned logn)
{
    int16_t t[512];(void)logn;
    for(unsigned i=0;i<512;++i)t[i]=(int16_t)a[i];
#if Q == 257
    pqc_q257_ntt512(t);
    for(unsigned i=0;i<512;++i)d[i]=represented(t[i]);
#else
    pqc_q769_ntt(t);
    for(unsigned lane=0;lane<128;++lane)for(unsigned j=0;j<4;++j)d[4*lane+j]=represented(t[4*lane_map(lane)+j]);
#endif
    pqc_secure_clear(t,sizeof(t));
}
static inline void iNTT(uint16_t *d,const uint16_t *a,unsigned logn)
{
    int16_t t[512];(void)logn;
#if Q == 257
    for(unsigned i=0;i<512;++i)t[i]=(int16_t)a[i];
    pqc_q257_invntt512(t);
    for(unsigned i=0;i<512;++i)d[i]=represented(t[i]);
#else
    for(unsigned lane=0;lane<128;++lane)for(unsigned j=0;j<4;++j)t[4*lane_map(lane)+j]=(int16_t)a[4*lane+j];
    pqc_q769_invntt(t);
    for(unsigned i=0;i<512;++i)d[i]=represented((int32_t)t[i]*9);
#endif
    pqc_secure_clear(t,sizeof(t));
}
static inline void mq_poly_mul_ntt(uint16_t *d,const uint16_t *a,const uint16_t *b,unsigned logn)
{
    (void)logn;
#if Q == 257
    int16_t x[512],y[512],z[512];
    for(unsigned i=0;i<512;++i){x[i]=(int16_t)a[i];y[i]=(int16_t)b[i];}
    pqc_q257_mul512(z,x,y);for(unsigned i=0;i<512;++i)d[i]=represented(z[i]);
    pqc_secure_clear(x,sizeof(x));pqc_secure_clear(y,sizeof(y));pqc_secure_clear(z,sizeof(z));
#else
    for(unsigned lane=0;lane<128;++lane){
        int16_t x[4],y[4],z[4];
        for(unsigned j=0;j<4;++j){x[j]=(int16_t)a[4*lane+j];y[j]=(int16_t)b[4*lane+j];}
        unsigned map=lane_map(lane);int16_t root=pqc_q769_zetas[64+map/2];if(map&1)root=(int16_t)-root;
        pqc_q769_basemul(z,x,y,root);
        for(unsigned j=0;j<4;++j)d[4*lane+j]=represented((int32_t)z[j]*9);
        pqc_secure_clear(x,sizeof(x));pqc_secure_clear(y,sizeof(y));pqc_secure_clear(z,sizeof(z));
    }
#endif
}
static inline int mq_poly_inv_ntt(uint16_t *d,const uint16_t *a,unsigned logn)
{
    int16_t x[512],z[512];unsigned failed=0;(void)logn;
    for(unsigned i=0;i<512;++i)x[i]=(int16_t)a[i];
#if Q == 257
    failed=(unsigned)pqc_q257_inverse512(z,x);
#else
    for(unsigned lane=0;lane<128;++lane){
        unsigned map=lane_map(lane);int16_t root=pqc_q769_zetas[64+map/2];if(map&1)root=(int16_t)-root;
        failed|=(unsigned)pqc_q769_baseinv(z+4*lane,x+4*lane,root);
    }
#endif
    if(!failed)for(unsigned i=0;i<512;++i)d[i]=represented((int32_t)z[i]*CTL_R32*CTL_R32);
    pqc_secure_clear(x,sizeof(x));pqc_secure_clear(z,sizeof(z));return failed==0;
}
static inline void mq_poly_sub(uint16_t *d,const uint16_t *a,const uint16_t *b,unsigned logn)
{ (void)logn;for(unsigned i=0;i<512;++i)d[i]=represented((int32_t)a[i]-b[i]); }
static inline void mq_poly_mul_ones_ntt(uint16_t *d,const uint16_t *a,unsigned logn)
{
    uint16_t ones[512];for(unsigned i=0;i<512;++i)ones[i]=CTL_R32;
    NTT(ones,ones,logn);mq_poly_mul_ntt(d,a,ones,logn);pqc_secure_clear(ones,sizeof(ones));
}
