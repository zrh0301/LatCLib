#ifndef PQC_FLIT_DECODE_H
#define PQC_FLIT_DECODE_H
#include "poly.h"
typedef struct { int16_t coeffs[N / 2]; } poly_f1;
#define poly_inv_in_F2 KEM_NAMESPACE(poly_inv_in_F2)
#define poly_decode_to_msg KEM_NAMESPACE(poly_decode_to_msg)
int poly_inv_in_F2(poly_f1 *f1, const poly *f);
/* Return the shared polynomial operator status; failure leaves msg unchanged. */
int poly_decode_to_msg(uint8_t msg[32], poly *c, poly_f1 *f1);
#endif
