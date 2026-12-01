#include "inverse.h"
#include "poly/ring769.h"
int baseinv_opt(int16_t out[4],const int16_t a[4],int16_t zeta)
{ return pqc_q769_baseinv(out,a,zeta); }
