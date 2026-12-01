/* Test executable only: --wrap=pseudoXOF,--wrap=sm3hash,--wrap=malloc.
 * No failure state or global RNG is added to the library. */
#include "../../alg/ngcc_ntre/internal.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned armed,calls,failure;
static int trip(void) { return armed && ++calls==failure; }
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n) { return trip() ? NULL : __real_malloc(n); }
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long n,const unsigned char *m,unsigned long long b,unsigned char *o)
{ return trip() ? -1 : __real_pseudoXOF(n,m,b,o); }
int __real_sm3hash(int,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_sm3hash(int n,const unsigned char *m,unsigned long long b,unsigned char *o)
{ return trip() ? -1 : __real_sm3hash(n,m,b,o); }
static int drng_bytes(void *ctx,uint8_t *out,size_t n)
{ return trip() ? -1 : get_random_number(ctx,out,(unsigned long long)n*8); }
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
int main(void)
{
    uint8_t seed[64]={0},pk[972],sk[1976],ct[972],ss[64],opk[972],osk[1976],oct[972],oss[64];
    DRNG_ctx rng;
    if(init_random_number(&rng,seed,64) ||
       pqc_ntre_keypair_with_rng(pk,972,sk,1976,drng_bytes,&rng) ||
       pqc_ntre_encaps_with_rng(ct,972,ss,64,pk,972,drng_bytes,&rng)) return 1;
    unsigned covered=0;
    /* Inject each observed RNG, hash and allocation failure; two extra runs use
     * the default local RNG and inject its five seed-derivation allocations.
     * Restrict those runs to initialization: random f rejection can vary later
     * call counts, whereas the injected-RNG schedules above are deterministic. */
    for(unsigned op=0;op<5;++op) {
        unsigned total=0;
        for(unsigned nth=0;nth<=total;++nth) {
            if(init_random_number(&rng,seed,64)) return 1;
            memset(opk,0xa5,972); memset(osk,0xa5,1976);
            memset(oct,0xa5,972); memset(oss,0xa5,64);
            calls=0;failure=nth;armed=1;
            int rc;
            if(op==0 || op==3) rc=pqc_ntre_keypair_with_rng(opk,972,osk,1976,op==0?drng_bytes:NULL,&rng);
            else if(op==1 || op==4) rc=pqc_ntre_encaps_with_rng(oct,972,oss,64,pk,972,op==1?drng_bytes:NULL,&rng);
            else rc=pqc_ntre_decaps_checked(oss,64,ct,972,sk,1976);
            armed=0;
            if(nth==0) { if(rc) return 1; total=op>=3 ? 5 : calls; continue; }
            if(rc==0 || ((op==0 || op==3) && (!zero(opk,972)||!zero(osk,1976))) ||
               ((op==1 || op==4) && (!zero(oct,972)||!zero(oss,64))) || (op==2 && !zero(oss,64))) {
                fprintf(stderr,"NTRE failure escaped: operation=%u call=%u/%u\n",op,nth,total); return 1;
            }
            ++covered;
        }
        printf("NTRE operation %u: %u injected failures rejected\n",op,total);
    }
    printf("NTRE: %u RNG/hash/allocation failures rejected with cleared outputs\n",covered);
    return 0;
}
