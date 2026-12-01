/* Incremental adapter to the library SHAKE256; no duplicate Keccak core.
 * These shared operations allocate no memory. sha3_update returns 1 on every
 * path for an initialized context; there is no runtime hash failure status. */
#ifndef PQC_NGCC_PHOENIX_SHAKE_COMPAT_H
#define PQC_NGCC_PHOENIX_SHAKE_COMPAT_H
#include "sym/keccak.h"
#include "util/secure_clear.h"
#define shake256_inc_init(s) shake256_init(s)
#define shake256_inc_absorb(s,m,n) ((void)sha3_update((s),(m),(n)))
#define shake256_inc_finalize(s) shake_xof_final(s)
#define shake256_inc_squeeze(o,n,s) shake_squeeze((s),(o),(n))
#endif
