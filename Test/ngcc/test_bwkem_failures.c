/* Link with --wrap=pseudoXOF,--wrap=sm3hash,--wrap=malloc and static libraries.
 * These hooks belong to this executable only; the library has no fault state. */
#include "../../alg/ngcc_bwkem/internal.h"
#include "../../alg/ngcc_bwkem/reference/symmetric.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned armed, calls, failure;
static int trip(void) { return armed && ++calls == failure; }
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n) { return trip() ? NULL : __real_malloc(n); }
int __real_pseudoXOF(unsigned long long,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudoXOF(unsigned long long n,const unsigned char *m,unsigned long long b,unsigned char *o)
{ return trip() ? -1 : __real_pseudoXOF(n,m,b,o); }
int __real_sm3hash(int,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_sm3hash(int n,const unsigned char *m,unsigned long long b,unsigned char *o)
{ return trip() ? -1 : __real_sm3hash(n,m,b,o); }
static int drng_bytes(void *ctx,uint8_t *out,size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int zero(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
int main(void)
{
  uint8_t seed[64]={0},pk[784],sk[1585],ct[768],ss[16],out_pk[784],out_sk[1585],out_ct[768],out_ss[16];
  DRNG_ctx rng;
  if(init_random_number(&rng,seed,64) ||
     pqc_bwkem_keypair_with_rng(pk,784,sk,1585,drng_bytes,&rng) ||
     pqc_bwkem_encaps_with_rng(ct,768,ss,16,pk,784,drng_bytes,&rng)) return 1;
  unsigned covered=0;
  for(unsigned op=0;op<3;++op) {
    unsigned total=0;
    for(unsigned nth=0;nth<=total;++nth) {
      if(init_random_number(&rng,seed,64)) return 1;
      memset(out_pk,0xa5,sizeof(out_pk)); memset(out_sk,0xa5,sizeof(out_sk));
      memset(out_ct,0xa5,sizeof(out_ct)); memset(out_ss,0xa5,sizeof(out_ss));
      calls=0; failure=nth; armed=1;
      int rc;
      if(op==0) rc=pqc_bwkem_keypair_with_rng(out_pk,784,out_sk,1585,drng_bytes,&rng);
      else if(op==1) rc=pqc_bwkem_encaps_with_rng(out_ct,768,out_ss,16,pk,784,drng_bytes,&rng);
      else rc=pqc_bwkem_decaps_checked(out_ss,16,ct,768,sk,1585);
      armed=0;
      if(nth==0) { if(rc) return 1; total=calls; continue; }
      if(rc==0 || (op==0 && (!zero(out_pk,784)||!zero(out_sk,1585))) ||
                  (op==1 && (!zero(out_ct,768)||!zero(out_ss,16))) ||
                  (op==2 && !zero(out_ss,16))) {
        fprintf(stderr,"BW-KEM failure escaped: operation=%u call=%u/%u\n",op,nth,total); return 1;
      }
      ++covered;
    }
  }
  /* The rare matrix-rejection refill uses its own allocation. */
  xof_state state;
  uint8_t block[XOF_BLOCKBYTES];
  kyber_iccs_xof_absorb(&state,seed,0,0);
  state.squeezed_bytes=3*XOF_BLOCKBYTES;
  memset(block,0xa5,sizeof(block));
  calls=0;failure=1;armed=1;
  int rc=kyber_iccs_xof_squeezeblocks(block,1,&state);
  armed=0;
  if(rc==0 || state.squeezed_bytes!=3*XOF_BLOCKBYTES || block[0]!=0xa5) return 1;
  printf("BW-KEM: %u hash/allocation failure cases and refill failure rejected\n",covered);
  return 0;
}
