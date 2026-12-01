/* Protocol-neutral arithmetic lives in the shared q=769 ring. */
#include "ntt.h"
#include "poly/ring769.h"
void ntt(int16_t *a) { pqc_q769_ntt(a); }
void invntt(int16_t *a) { pqc_q769_invntt(a); }
void basemul(int16_t *c,const int16_t *a,const int16_t *b,int16_t zeta)
{ pqc_q769_basemul(c,a,b,zeta); }
