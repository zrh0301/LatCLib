/* DTRU-Light, NGCC kem-14; derived from the submitted reference implementation
 * at ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * ICCS supplies submission software without a warranty of uninterrupted/error-free
 * operation and takes no responsibility for use for other purposes. No separate
 * permissive candidate license was present in the archived source tree.
 * Adapted to shared LatCLib field, polynomial, packing and RNG/hash operators. */
#include "../namespace.h"
#include <stdint.h>
#include <stdio.h>
#include "params.h"
#include "reduce.h"
#include "poly.h"
#include "coding.h"
#include "poly/poly16.h"
#include "inverse.h"
#include "ntt.h"

void poly_reduce(poly *a)
{
  for (int i = 0; i < DTRU_N; ++i)
    a->coeffs[i] = barrett_reduce(a->coeffs[i]);
}

void poly_freeze(poly *a)
{
  poly_reduce(a);
  for (int i = 0; i < DTRU_N; ++i)
    a->coeffs[i] = fqcsubq(a->coeffs[i]);
}

void poly_add(poly *c, const poly *a, const poly *b)
{
  fp16_poly_add(c->coeffs, a->coeffs, b->coeffs, DTRU_N);
}

void poly_multi_p(poly *b, const poly *a)
{
  for (int i = 0; i < DTRU_N / 2; ++i)
  {
    b->coeffs[i         ] = a->coeffs[i+DTRU_N/2] + a->coeffs[i];
    b->coeffs[i+DTRU_N/2] = a->coeffs[i+DTRU_N/2] - a->coeffs[i];
  }
}


void poly_sample_keygen_f(poly *a, const unsigned char *buf)
{
  fp16_poly_cbd(a->coeffs, DTRU_N, buf, 1);
}

void poly_sample_keygen_g(poly *a, const unsigned char *buf)
{
  fp16_poly_cbd(a->coeffs, DTRU_N, buf, 2);
}

void poly_sample_enc_r(poly *a, const unsigned char *buf)
{
  fp16_poly_cbd(a->coeffs, DTRU_N, buf, 1);
}

void poly_sample_enc_e(poly *a, const unsigned char *buf)
{
  fp16_poly_cbd(a->coeffs, DTRU_N, buf, 2);
}

void poly_ntt(poly *b)
{
  ntt(b->coeffs);
}

void poly_invntt(poly *b)
{
  invntt(b->coeffs);
}

void poly_basemul(poly *c, const poly *a, const poly *b)
{
  for (int i = 0; i < DTRU_N / 8; ++i)
  {
    basemul(c->coeffs + 8 * i,
            a->coeffs + 8 * i,
            b->coeffs + 8 * i,
            zetas[64 + i]);
    basemul(c->coeffs + 8 * i + 4,
            a->coeffs + 8 * i + 4,
            b->coeffs + 8 * i + 4,
            -zetas[64 + i]);
  }
}

int poly_baseinv(poly *b, const poly *a)
{
  int r = 0;
  for (int i = 0; i < DTRU_N / 8; ++i)
  {
    if(r != 0)   return r;
    r += baseinv_opt(b->coeffs + 8 * i,
                    a->coeffs + 8 * i,
                    zetas[64 + i]);
    if(r != 0)   return r;
    r += baseinv_opt(b->coeffs + 8 * i + 4,
                    a->coeffs + 8 * i + 4,
                    -zetas[64 + i]);
  }
  return r;
}


void poly_encode_compress(poly *c,
                          const poly *sigma,
                          const unsigned char *msg)
{
  unsigned int i, j;
  int16_t mask;
  uint8_t mh[DTRU_N / 8];
  uint8_t tmp;
  int16_t s;
  int32_t t;
  for (i = 0; i < DTRU_MSGBYTES; i++)
  {
    tmp = msg[i] & 0xF;
    mh[2 * i] = encode_e8(tmp);
    mh[2 * i + DTRU_N / 16] = mh[2 * i];

    tmp = (msg[i] >> 4) & 0xF;
    mh[2 * i + 1] = encode_e8(tmp);
    mh[2 * i + 1 + DTRU_N / 16] = mh[2 * i + 1];
  }

  for (i = 0; i < DTRU_N / 8; i++)
  {
    for (j = 0; j < 8; j++)
    {
      mask = -(int16_t)((mh[i] >> j) & 1);
      s = sigma->coeffs[8 * i + j] + (mask & ((DTRU_Q + 1) >> 1));
      t = ((int32_t)(s << DTRU_LOGQ2) + (DTRU_Q >> 1)) / DTRU_Q;
      c->coeffs[8 * i + j] = t & (DTRU_Q2 - 1);
    }
  }
}

void poly_decode(unsigned char *msg,
                 const poly *cf)
{
  unsigned int i, j;
  int16_t tmp_mp[16];

  for (i = 0; i < DTRU_MSGBYTES; i++)
  {
    msg[i] = 0;
  }

  for (i = 0; i < DTRU_N / 16; i++)
  {
    for (j = 0; j < 8; j++)
    {
      tmp_mp[j] = cf->coeffs[8 * i + j];
      tmp_mp[j + 8] = cf->coeffs[8 * i + j + DTRU_N / 2];
    }
    msg[i >> 1] |= decode_e8(tmp_mp) << ((i & 1) << 2);
  }
}
