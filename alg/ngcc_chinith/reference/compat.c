#include "macros.h"
#include "compat.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>

/* The fallback implementation tries to be as generic as possible. While all callers in this code
 * base satisfy all requirements, we still check them. Thereby, the fallback implementation may be
 * of use for others as well. */
int timingsafe_bcmp(const void* a, const void* b, size_t len) {
  const unsigned char* p1 = a;
  const unsigned char* p2 = b;

  unsigned int res = 0;
  for (; len; --len, ++p1, ++p2) {
    res |= *p1 ^ *p2;
  }
  return res;
}

/* `explicit_bzero` is provided as a `static inline` fallback via
 * `fallbacks.h` when the standalone bundle build is used. To avoid
 * duplicate definitions we no longer provide a separate definition here.
 */
