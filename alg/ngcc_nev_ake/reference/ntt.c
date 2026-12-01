#include "math.h"
void pqc_nev_ntt(int16_t *a)
{ pqc_q1409_ntt64(a); }

void pqc_nev_invntt(int16_t *a)
{ pqc_q1409_invntt64(a); }
