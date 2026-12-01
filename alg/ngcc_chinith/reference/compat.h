/* Remove unused internal helpers; public scheme and test entrypoints are retained. */
/*
* several compatibility functions for C11 and OpenBSD/FreeBSD adapted from sm4th
*/

#ifndef COMPAT_H
#define COMPAT_H

#include "macros.h"
#include <stddef.h>

/* Internal C11 initialization support; not part of the public C++ interface. */
#ifndef __cplusplus
#include <stdatomic.h>

/* Publish immutable tables/parameters once, including concurrent first use. */
typedef atomic_uint ref_once_t;
#define REF_ONCE_INIT ATOMIC_VAR_INIT(0u)

static inline void ref_call_once(ref_once_t* state, void (*initialize)(void)) {
  if (atomic_load_explicit(state, memory_order_acquire) == 2u) {
    return;
  }
  unsigned int expected = 0u;
  if (atomic_compare_exchange_strong_explicit(state, &expected, 1u,
                                             memory_order_acq_rel, memory_order_acquire)) {
    initialize();
    atomic_store_explicit(state, 2u, memory_order_release);
  } else {
    while (atomic_load_explicit(state, memory_order_acquire) != 2u) {
      /* The initializer does not allocate or call back into this once object. */
    }
  }
}
#endif


#include "endian_compat.h"

/**
 * Compatibility implementation of timingsafe_bcmp from OpenBSD 4.9 and FreeBSD 12.0.
 */
int timingsafe_bcmp(const void* a, const void* b, size_t len);

/**
 * Compatibility implementation of explicit_bzero
 */
#include "util/secure_clear.h"
#define explicit_bzero pqc_secure_clear

#include <string.h>
/* Provide prototype for `mempcpy`. Some build configurations force-include
 * `fallbacks.h` which already defines a `static inline mempcpy`. To avoid
 * duplicate symbol definitions we only declare the function here and let the
 * fallback or a platform libc provide the definition.
 */
static inline void *chinith_mempcpy(void *dst, const void *src, size_t n) {
  memcpy(dst, src, n); return (unsigned char *)dst + n;
}
#define mempcpy chinith_mempcpy

#include <limits.h>
#include <stdint.h>

/* helper functions for left and right rotations of bytes */








/* helper functions for byte parity: 0 if even number of bits are set, 1 if odd number of bts are
 * set */
static inline uint8_t parity8(uint8_t n) {
  n ^= n >> 4;
  n ^= n >> 2;
  n ^= n >> 1;
  return !((~n) & 1);
}

#endif
