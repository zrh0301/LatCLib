/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#include "poly.h"
#include "minal.h"
#include "poly/ntt16.h"
#include "poly/poly16.h"
#include "util/secure_clear.h"
#include "params.h"
#include "reduce.h"
#include <assert.h>
#include <stddef.h>
#include <stdint.h>

void
poly_compress (uint8_t r[KEM_POLYCOMPRESSEDBYTES], const poly *a)
{
	unsigned int i, j;
	uint16_t t[8], u;
	uint32_t d0;
	for (i = 0; i < KEM_N / 8; i++)
		{
			for (j = 0; j < 8; j++)
				{

					u = freeze (a->coeffs[8 * i + j]);
					assert (u < KEM_Q);

					d0 = u << LOG2T; 

					d0 += KEM_Q_2; 

					d0 *= KEM_Q_DENOM; 

					d0 >>= 26; 

					t[j] = d0 & LOG2T_BITMASK;
				}

			r[0] = (t[0] >> 0) | (t[1] << 6);
			r[1] = (t[1] >> 2) | (t[2] << 4);
			r[2] = (t[2] >> 4) | (t[3] << 2);
			r[3] = (t[4] >> 0) | (t[5] << 6);
			r[4] = (t[5] >> 2) | (t[6] << 4);
			r[5] = (t[6] >> 4) | (t[7] << 2);
			r += 6;
		}
}

void
poly_decompress (poly *r, const uint8_t a[KEM_POLYCOMPRESSEDBYTES])
{
	unsigned int i, j;
	uint8_t t[8];
	for (i = 0; i < KEM_N / 8; i++)
		{
			t[0] = (a[0] >> 0);
			t[1] = (a[0] >> 6) | (a[1] << 2);
			t[2] = (a[1] >> 4) | (a[2] << 4);
			t[3] = (a[2] >> 2);
			t[4] = (a[3] >> 0);
			t[5] = (a[3] >> 6) | (a[4] << 2);
			t[6] = (a[4] >> 4) | (a[5] << 4);
			t[7] = (a[5] >> 2);
			a += 6;

			for (j = 0; j < 8; j++)

				r->coeffs[8 * i + j]
						= ((uint32_t)(t[j] & LOG2T_BITMASK) * KEM_Q + 32) >> LOG2T;
		}
}

void
poly_tobytes (uint8_t r[KEM_POLYBYTES], const poly *a)
{
    int16_t t[KEM_N];
    for (unsigned i=0;i<KEM_N;++i) t[i]=(int16_t)a->coeffs[i];
    fp16_poly_encode(r,t,KEM_N,12);
    pqc_secure_clear(t,sizeof(t));
}

void
poly_frombytes (poly *r, const uint8_t a[KEM_POLYBYTES])
{
    int16_t t[KEM_N];
    fp16_poly_decode(t,a,KEM_N,12);
    for (unsigned i=0;i<KEM_N;++i) r->coeffs[i]=(uint16_t)t[i];
    pqc_secure_clear(t,sizeof(t));
}

void
poly_frommsg (poly *r, const uint8_t msg[KEM_INDCPA_MSGBYTES])
{
	unsigned int i, j;
	int16_t codeword[2];
	uint8_t
			msg_bits[4]; 

	size_t base = 0;
	for (i = 0; i < KEM_N / 4; i++)
		{
			for (j = 0; j < 8; j += 4)
				{
					msg_bits[0] = (msg[i] >> (j + 3)) & 1;
					msg_bits[1] = (msg[i] >> (j + 2)) & 1;
					msg_bits[2] = (msg[i] >> (j + 1)) & 1;
					msg_bits[3] = (msg[i] >> (j + 0)) & 1;

					minal_b2_code_encode (codeword, msg_bits);

					r->coeffs[base] = codeword[0];
					r->coeffs[base + KEM_N / 2] = codeword[1];

					base++;
				}
		}
}

void
poly_tomsg (uint8_t msg[KEM_INDCPA_MSGBYTES], const poly *a)
{
	unsigned int i, j;
	int16_t codeword[2];
	uint32_t base = 0;

	for (i = 0; i < KEM_N / 4; i++)
		{
			msg[i] = 0;
			for (j = 0; j < 8; j += 4)
				{
					codeword[0] = (int16_t)a->coeffs[base];
					codeword[1] = (int16_t)a->coeffs[base + KEM_N / 2];
					msg[i] |= (minal_b2_code_decode (codeword) << j);

					base++;
				}
		}
}

void
poly_ntt (poly *r)
{
    int16_t t[KEM_N];
    /* Decode may supply all 12-bit values. Canonicalize before the shared
     * transform's documented signed-range contract. */
    for (unsigned i=0;i<KEM_N;++i) t[i]=(int16_t)freeze(r->coeffs[i]);
    pqc_ntt64(t);
    for (unsigned i=0;i<KEM_N;++i) r->coeffs[i]=(uint16_t)(t[i]+((t[i]>>15)&KEM_Q));
    pqc_secure_clear(t,sizeof(t));
}

void
poly_invntt_tomont (poly *r)
{
    int16_t t[KEM_N];
    /* Decode may supply all 12-bit values. Canonicalize before the shared
     * transform's documented signed-range contract. */
    for (unsigned i=0;i<KEM_N;++i) t[i]=(int16_t)freeze(r->coeffs[i]);
    pqc_invntt64(t);
    for (unsigned i=0;i<KEM_N;++i) r->coeffs[i]=(uint16_t)(t[i]+((t[i]>>15)&KEM_Q));
    pqc_secure_clear(t,sizeof(t));
}

void
poly_basemul_montgomery (poly *r, const poly *a, const poly *b)
{
	int j;
	uint16_t t;
	for (j = 0; j < KEM_N; j++)
		{
			t = montgomery_reduce (MONT_2
														 * (uint32_t)b->coeffs[j]); 
			r->coeffs[j] = montgomery_reduce (a->coeffs[j] * t);
			r->coeffs[j] = barrett_reduce (r->coeffs[j]);
		}
}

void
poly_reduce (poly *r)
{
	unsigned int i;
	for (i = 0; i < KEM_N; i++)
		{
			r->coeffs[i] = barrett_reduce (r->coeffs[i]);
		}
}

void
poly_add (poly *r, const poly *a, const poly *b)
{
	unsigned int i;
	for (i = 0; i < KEM_N; i++)
		{
			r->coeffs[i] = barrett_reduce (a->coeffs[i] + b->coeffs[i]);
		}
}

void
poly_sub (poly *r, const poly *a, const poly *b)
{
	unsigned int i;
	for (i = 0; i < KEM_N; i++)
		{
			r->coeffs[i] = barrett_reduce (a->coeffs[i] + 3 * KEM_Q - b->coeffs[i]);
		}
}

void
poly_tomont (poly *r)
{
	unsigned int i;

	for (i = 0; i < KEM_N; i++)
		{
			r->coeffs[i] = montgomery_reduce ((uint32_t)r->coeffs[i] * MONT_2);
			r->coeffs[i] = barrett_reduce (r->coeffs[i]);
		}
}

void
poly_freeze (poly *r)
{
	for (int i = 0; i < KEM_N; i++)
		{
			r->coeffs[i] = freeze (r->coeffs[i]);
		}
}
