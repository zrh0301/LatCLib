#include "verify.h"
#include "util/ct.h"
int verify(const uint8_t *a, const uint8_t *b, size_t n)
{ return 1 ^ pqc_ct_equal(a, b, n); }
void cmov(uint8_t *r, const uint8_t *x, size_t n, uint8_t b)
{ pqc_ct_select(r, x, n, b); }
void cmov_int16(int16_t *r, int16_t v, uint16_t b)
{
  uint16_t mask = (uint16_t)(0u - b);
  *r = (int16_t)(((uint16_t)*r & (uint16_t)~mask) | ((uint16_t)v & mask));
}
