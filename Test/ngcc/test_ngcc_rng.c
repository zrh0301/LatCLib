#include "ngcc/rng.h"
#include <stdio.h>
#include <string.h>
#include <limits.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"NGCC RNG line %d\n",__LINE__); return 1; } } while (0)
typedef struct { unsigned calls; int fail; } callback_state;
static int callback(void *ctx, uint8_t *out, size_t n)
{
    callback_state *s = ctx;
    ++s->calls;
    memset(out, 0x5a, n);
    return s->fail ? -1 : 0;
}
static int all_zero(const void *p, size_t n)
{
    const unsigned char *bytes = p;
    for (size_t i=0;i<n;++i) if (bytes[i] != 0) return 0;
    return 1;
}
int main(void)
{
    pqc_ngcc_rng state={0}, copy;
    uint8_t a[37], b[37];
    callback_state cb={0};
    memset(a,0xa5,sizeof(a));
    CHECK(pqc_ngcc_rng_bytes(&state,a,sizeof(a)) != 0 && a[0]==0xa5);
    CHECK(pqc_ngcc_rng_init(&state,callback,&cb)==0);
    CHECK(pqc_ngcc_rng_bytes(&state,NULL,0)==0 && cb.calls==0);
    CHECK(pqc_ngcc_rng_bytes(&state,a,sizeof(a))==0 && cb.calls==1 && a[36]==0x5a);
    cb.fail=1;
    CHECK(pqc_ngcc_rng_bytes(&state,a,sizeof(a))!=0 && cb.calls==2 && all_zero(a,sizeof(a)));
    CHECK(pqc_ngcc_rng_bytes(&state,NULL,1)!=0 && cb.calls==2);
    if (SIZE_MAX > ULLONG_MAX / 8) {
        a[0]=0xa5;
        CHECK(pqc_ngcc_rng_bytes(&state,a,SIZE_MAX)!=0 && a[0]==0xa5 && cb.calls==2);
    }
    CHECK(pqc_ngcc_rng_init(&state,NULL,NULL)==0);
    copy=state;
    CHECK(pqc_ngcc_rng_bytes(&state,NULL,0)==0 && memcmp(&copy,&state,sizeof(state))==0);
    /* Copied owned state must not retain a pointer into the original object. */
    CHECK(pqc_ngcc_rng_bytes(&state,a,sizeof(a))==0);
    CHECK(pqc_ngcc_rng_bytes(&copy,b,sizeof(b))==0 && memcmp(a,b,sizeof(a))==0);
    pqc_ngcc_rng_clear(&copy); pqc_ngcc_rng_clear(&state);
    CHECK(all_zero(&state,sizeof(state)) && all_zero(&copy,sizeof(copy)));
    CHECK(pqc_ngcc_rng_bytes(&state,a,sizeof(a))!=0);
    CHECK(pqc_ngcc_rng_init(NULL,NULL,NULL)!=0);
    pqc_ngcc_rng_clear(NULL);
    puts("NGCC RNG callback, failure, zero-length, copied state and clearing contracts passed");
    return 0;
}
