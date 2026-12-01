#include "reduce.h"
#include "poly/fp32.h"
int32_t montgomery_reduce(int64_t a){return fp32_mont_reduce_raw(a,Q,UINT32_C(2263105025));}
int32_t reduce32(int32_t a)
{
    /* Preserve submitted Barrett rounding, with explicit floor division for
     * negative intermediates rather than implementation-defined right shift. */
    int64_t t=(int64_t)a*BARRETT_MU+INT64_C(2147483648);
    int64_t quotient=t/INT64_C(4294967296);
    quotient-=(t<0 && t%INT64_C(4294967296)!=0);
    return (int32_t)((int64_t)a-quotient*Q);
}
int32_t caddq(int32_t a){return a+(int32_t)((uint32_t)a>>31)*Q;}
int32_t freeze(int32_t a){return caddq(reduce32(a));}
