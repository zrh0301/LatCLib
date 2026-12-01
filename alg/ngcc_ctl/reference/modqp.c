#include "inner.h"

#include "poly/ring64513.h"
#include "util/secure_clear.h"

/* see inner.h */
void
pqc_ctl_ref_polyqp_mulneg(int16_t *d, const int16_t *a, const int32_t *b,
	unsigned logn, uint32_t *tmp)
{
    int32_t x[512],y[512];(void)logn;(void)tmp;
    for(unsigned i=0;i<512;++i){x[i]=a[i];y[i]=(int32_t)(-(int64_t)b[i]%64513);}
    pqc_q64513_ntt512(x);pqc_q64513_ntt512(y);pqc_q64513_mul512(x,x,y);pqc_q64513_invntt512(x);
    for(unsigned i=0;i<512;++i)d[i]=(int16_t)x[i];
    pqc_secure_clear(x,sizeof(x));pqc_secure_clear(y,sizeof(y));
}
