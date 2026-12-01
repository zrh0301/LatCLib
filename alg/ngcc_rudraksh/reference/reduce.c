/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#include "params.h"
#include "reduce.h"
#include <stdint.h>
#include <stdio.h>

uint16_t montgomery_reduce(uint32_t a)
{
  uint32_t u;

  u = (a * QINV);
  u &= ((1<<RLOG)-1);
  u *= KEM_Q;
  a = a + u;
  return a >> RLOG;
}

uint16_t barrett_reduce(uint16_t a)
{
  uint32_t u;
  u = (a*19) >> 16;
  u *= KEM_Q;
  a = a-u;
  return a;
}

uint16_t freeze(uint16_t x)
{
  uint16_t m,r;
  int16_t c;
  r = barrett_reduce(x);

  m = r - KEM_Q;
  c = m;
  c >>= 15; 
  r = m ^ ((r^m)&c); 

  return r;
}
