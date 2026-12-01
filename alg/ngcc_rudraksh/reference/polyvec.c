/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#include "polyvec.h"
#include "reduce.h"
void polyvec_compress(uint8_t r[KEM_POLYVECCOMPRESSEDBYTES],const polyvec *a) {polyvec_tobytes(r,a); }
void polyvec_decompress(polyvec *r,const uint8_t a[KEM_POLYVECCOMPRESSEDBYTES]) {polyvec_frombytes(r,a); }
void
polyvec_tobytes (uint8_t r[KEM_POLYVECBYTES], const polyvec *a)
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		poly_tobytes (r + i * KEM_POLYBYTES, &a->vec[i]);
}

void
polyvec_frombytes (polyvec *r, const uint8_t a[KEM_POLYVECBYTES])
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		poly_frombytes (&r->vec[i], a + i * KEM_POLYBYTES);
}

void
polyvec_ntt (polyvec *r)
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		{

			poly_ntt (&r->vec[i]);
		}
}

void
polyvec_invntt_tomont (polyvec *r)
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		poly_invntt_tomont (&r->vec[i]);
}

void
polyvec_basemul_acc_montgomery (poly *r, const polyvec *a, const polyvec *b)
{
	int i, j;
	uint16_t t;
	for (j = 0; j < KEM_N; j++)
		{
			t = montgomery_reduce ((uint32_t)b->vec[0].coeffs[j] * MONT_2);
			r->coeffs[j] = montgomery_reduce ((uint32_t)a->vec[0].coeffs[j] * t);
			for (i = 1; i < KEM_L; i++)
				{
					t = montgomery_reduce ((uint32_t)b->vec[i].coeffs[j] * MONT_2);
					r->coeffs[j]
							+= montgomery_reduce ((uint32_t)a->vec[i].coeffs[j] * t);

					r->coeffs[j] = barrett_reduce (r->coeffs[j]);
				}
		}
}

void
polyvec_reduce (polyvec *r)
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		poly_reduce (&r->vec[i]);
}

void
polyvec_add (polyvec *r, const polyvec *a, const polyvec *b)
{
	unsigned int i;
	for (i = 0; i < KEM_L; i++)
		poly_add (&r->vec[i], &a->vec[i], &b->vec[i]);
}
