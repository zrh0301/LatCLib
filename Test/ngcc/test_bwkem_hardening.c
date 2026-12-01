#include "../../alg/ngcc_bwkem/internal.h"
#include "../../alg/ngcc_bwkem/reference/poly.h"
#include "../../alg/ngcc_bwkem/reference/BWcoding.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
static int drng_bytes(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int bad_rng(void *ctx, uint8_t *out, size_t n)
{ (void)ctx; memset(out,0x37,n); return -1; }
static int zero(const uint8_t *p, size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]) return 0; return 1; }
int main(void)
{
  uint8_t seed[64]={0},pk[784],sk[1585],ct[768],ss[16],r1[16],r2[16],input[784];
  DRNG_ctx rng;
  if (init_random_number(&rng,seed,sizeof(seed)) ||
      pqc_bwkem_keypair_with_rng(pk,sizeof(pk),sk,sizeof(sk),drng_bytes,&rng) ||
      pqc_bwkem_encaps_with_rng(ct,sizeof(ct),ss,sizeof(ss),pk,sizeof(pk),drng_bytes,&rng) ||
      pqc_bwkem_decaps_checked(r1,sizeof(r1),ct,sizeof(ct),sk,sizeof(sk)) || memcmp(ss,r1,16)) return 1;
  /* Each ciphertext byte is tampered, and rejection must depend on received c. */
  for (size_t i=0;i<sizeof(ct);++i) {
    ct[i]^=1;
    if (pqc_bwkem_decaps_checked(r1,16,ct,768,sk,1585) ||
        pqc_bwkem_decaps_checked(r2,16,ct,768,sk,1585) ||
        memcmp(r1,r2,16) || !memcmp(r1,ss,16)) return 1;
    memcpy(input,sk+sizeof(sk)-16,16); memcpy(input+16,ct,768);
    if (pseudoXOF(128,input,sizeof(input)*8,r2) || memcmp(r1,r2,16)) return 1;
    ct[i]^=1;
  }
  memset(r1,0xa5,sizeof(r1));
  if (pqc_bwkem_decaps_checked(r1,16,ct,767,sk,1585)==0 || r1[0]!=0xa5 ||
      pqc_bwkem_decaps_checked(NULL,16,ct,768,sk,1585)==0 ||
      pqc_bwkem_keypair_with_rng(pk,783,sk,1585,bad_rng,NULL)==0 ||
      pqc_bwkem_encaps_with_rng(ct,768,ss,16,pk,783,bad_rng,NULL)==0) return 1;
  if (pqc_bwkem_keypair_with_rng(pk,784,sk,1585,bad_rng,NULL)==0 ||
      !zero(pk,sizeof(pk)) || !zero(sk,sizeof(sk))) return 1;
  if (pqc_bwkem_encaps_with_rng(ct,768,ss,16,pk,784,bad_rng,NULL)==0 ||
      !zero(ct,sizeof(ct)) || !zero(ss,sizeof(ss))) return 1;
  /* Exhaust all centered coefficients against the submitted signed rounding.
   * This checks the branch-removal's rounding behavior through the decoder. */
  poly p,q;
  for (int v=-1664;v<=1664;++v) {
    for(unsigned i=0;i<256;++i) {
      int a=((v+(int)i+1664)%3329)-1664;
      p.coeffs[i]=(int16_t)a;
      int num=a*4096;
      int scaled=num<0 ? -((-num+1664)/3329) : (num+1664)/3329;
      q.coeffs[i]=(int16_t)((unsigned)scaled&4095);
    }
    poly_tomsg(r1,&p); codec_decode(r2,q.coeffs);
    if(memcmp(r1,r2,16)) return 1;
  }
  puts("BW-KEM rejection, boundary, RNG and signed-rounding regressions passed");
  return 0;
}
