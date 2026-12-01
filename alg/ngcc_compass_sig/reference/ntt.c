/* The protocol's NTT convention equals the shared q=2081281 plan. */
#include "ntt.h"
#undef Q /* shared API has context arguments traditionally named Q */
#include "poly/poly.h"
#include <stdlib.h>
static ntt_plan plan(void)
{
    const ring_ctx ring={{2081281,UINT32_C(2263105025),1284593,153022},256,RING_XN_PLUS_ONE};
    ntt_plan p;
    /* Fixed public constants; failure is an internal build-contract error. */
    if(ntt_plan_init_256(&p,&ring,8))abort();
    return p;
}
void ntt(int32_t a[N]){ntt_plan p=plan();poly_ntt(a,&p);}
void invntt_tomont(int32_t a[N]){ntt_plan p=plan();poly_invntt(a,&p);}
