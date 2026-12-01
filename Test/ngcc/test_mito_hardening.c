/* Length, error propagation, rejection, and independent binary ring checks. */
#include "../../alg/ngcc_mito/internal.h"
#include "../../alg/ngcc_mito/namespace.h"
#include "../../alg/ngcc_mito/reference/mito_pke.h"
#include "../../alg/ngcc_mito/reference/gf2x.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
static int fault_kind,fail_at,calls;
static int hit(int kind) { if(fault_kind!=kind)return 0;return ++calls==fail_at; }
int __real_pseudohash(int,const unsigned char *,unsigned long long,unsigned char *);
int __wrap_pseudohash(int n,const unsigned char *in,unsigned long long bits,unsigned char *out) {
 if(hit(1))return -7;
 return __real_pseudohash(n,in,bits,out);
}
int __real_get_random_number(DRNG_ctx *,unsigned char *,unsigned long long);
int __wrap_get_random_number(DRNG_ctx *ctx,unsigned char *out,unsigned long long n) {
 if(hit(2))return -7;
 return __real_get_random_number(ctx,out,n);
}
int __real_init_random_number(DRNG_ctx *,const unsigned char *,unsigned long long);
int __wrap_init_random_number(DRNG_ctx *ctx,const unsigned char *seed,unsigned long long n) {
 if(hit(3))return -7;
 return __real_init_random_number(ctx,seed,n);
}
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
 if(fault_kind==4 && n==87*sizeof(uint32_t)) { calls++;return NULL; }
 return __real_malloc(n);
}
static int rng(void *ctx,uint8_t *out,size_t n) { return get_random_number(ctx,out,(unsigned long long)n*8); }
static int failed_rng(void *ctx,uint8_t *out,size_t n) { (void)ctx;memset(out,0x66,n);return -1; }
static int unchanged(const uint8_t *p,size_t n) { for(size_t i=0;i<n;i++)if(p[i]!=0xa5)return 0;return 1; }
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"Mito check line %d\n",__LINE__);return 1; } } while(0)
static int ring_check(void) {
 uint64_t a[VEC_N_SIZE_64]={0},b[VEC_N_SIZE_64]={0},got[VEC_N_SIZE_64],want[VEC_N_SIZE_64]={0};
 unsigned support[]={0,1,63,64,127,128,1023,15372};
 for(unsigned i=0;i<sizeof(support)/sizeof(*support);i++)a[support[i]/64]^=UINT64_C(1)<<(support[i]%64);
 for(unsigned j=0;j<PARAM_N;j++) if((j*31u+17u)%101u<53)b[j/64]^=UINT64_C(1)<<(j%64);
 for(unsigned i=0;i<sizeof(support)/sizeof(*support);i++)
  for(unsigned j=0;j<PARAM_N;j++)if((b[j/64]>>(j%64))&1) {
   unsigned k=(support[i]+j)%PARAM_N;want[k/64]^=UINT64_C(1)<<(k%64);
  }
 CHECK(vect_mul_1(got,a,b)==0);CHECK(!memcmp(want,got,sizeof(got)));return 0;
}
int main(void) {
 uint8_t pk[3908],sk[4052],ct[5796],ss[64],out[64],again[64],mut[5796];
 uint8_t pkout[3908],skout[4052],ctout[5796],seed[32]={0};DRNG_ctx drng;
 CHECK(!ring_check());CHECK(!init_random_number(&drng,seed,sizeof(seed)));
 CHECK(!pqc_mito_keypair_with_rng(pk,sizeof(pk),sk,sizeof(sk),rng,&drng));
 CHECK(!pqc_mito_encaps_with_rng(ct,sizeof(ct),ss,sizeof(ss),pk,sizeof(pk),rng,&drng));
 CHECK(!pqc_mito_decaps_checked(out,sizeof(out),ct,sizeof(ct),sk,sizeof(sk))&&!memcmp(ss,out,64));
 memset(out,0xa5,64);
 CHECK(pqc_mito_decaps_checked(out,64,ct,sizeof(ct)-1,sk,sizeof(sk))!=0 && unchanged(out,64));
 CHECK(pqc_mito_decaps_checked(out,64,ct,sizeof(ct)+1,sk,sizeof(sk))!=0 && unchanged(out,64));
 CHECK(pqc_mito_decaps_checked(out,64,ct,sizeof(ct),sk,sizeof(sk)-1)!=0);
 CHECK(pqc_mito_decaps_checked(out,63,ct,sizeof(ct),sk,sizeof(sk))!=0);
 memset(pkout,0xa5,sizeof(pkout));memset(skout,0xa5,sizeof(skout));
 CHECK(pqc_mito_keypair_with_rng(pkout,sizeof(pkout),skout,sizeof(skout),failed_rng,NULL)!=0);
 CHECK(unchanged(pkout,sizeof(pkout))&&unchanged(skout,sizeof(skout)));
 memset(ctout,0xa5,sizeof(ctout));memset(out,0xa5,64);
 CHECK(pqc_mito_encaps_with_rng(ctout,sizeof(ctout),out,64,pk,sizeof(pk),failed_rng,NULL)!=0);
 CHECK(unchanged(ctout,sizeof(ctout))&&unchanged(out,64));
 /* Independently derive J from exact bytes; no structure size or padding. */
 uint8_t in[64+16+5796],expected[64];CHECK(!pseudohash(512,pk,sizeof(pk)*8,in));
 memcpy(in+64,sk+3908+64,16);
 for(unsigned i=0;i<22;i++) {
  unsigned position=(i*383u)%sizeof(mut),bit=i%8;
  /* The two u vectors end with three noncanonical high bits. Masking copied
   * convolution inputs must not change hashing/rejection of their raw bytes. */
  if(i>=16) { position=((i-16)/3+1)*((PARAM_N+7)/8)-1;bit=5+(i-16)%3; }
  memcpy(mut,ct,sizeof(mut));mut[position]^=(uint8_t)(1u<<bit);
  memcpy(in+80,mut,sizeof(mut));CHECK(!pseudohash(512,in,sizeof(in)*8,expected));
  CHECK(!pqc_mito_decaps_checked(out,64,mut,sizeof(mut),sk,sizeof(sk)));
  CHECK(!pqc_mito_decaps_checked(again,64,mut,sizeof(mut),sk,sizeof(sk)));
  CHECK(!memcmp(out,expected,64)&&!memcmp(out,again,64)&&memcmp(out,ss,64));
 }
 /* Original y sampler allocated 87 uint32_t entries and dereferenced NULL.
  * The bounded sampler now has no such allocation; normal keygen still works. */
 CHECK(!init_random_number(&drng,seed,sizeof(seed)));fault_kind=4;calls=0;
 CHECK(!pqc_mito_keypair_with_rng(pkout,sizeof(pkout),skout,sizeof(skout),rng,&drng));
 fault_kind=0;CHECK(calls==0);
 unsigned tested=0;
 for(int op=0;op<3;op++)for(int kind=1;kind<=3;kind++) {
  int targets[]={1,2,3,7,50,100};
  for(unsigned j=0;j<sizeof(targets)/sizeof(*targets);j++) {
   CHECK(!init_random_number(&drng,seed,sizeof(seed)));
   memset(pkout,0xa5,sizeof(pkout));memset(skout,0xa5,sizeof(skout));
   memset(ctout,0xa5,sizeof(ctout));memset(out,0xa5,sizeof(out));
   fault_kind=kind;fail_at=targets[j];calls=0;int rc;
   if(op==0)rc=pqc_mito_keypair_with_rng(pkout,sizeof(pkout),skout,sizeof(skout),rng,&drng);
   else if(op==1)rc=pqc_mito_encaps_with_rng(ctout,sizeof(ctout),out,64,pk,sizeof(pk),rng,&drng);
   else rc=pqc_mito_decaps_checked(out,64,ct,sizeof(ct),sk,sizeof(sk));
   fault_kind=0;
   if(calls>=fail_at) {
    CHECK(rc!=0);
    CHECK(op!=0 || (unchanged(pkout,sizeof(pkout))&&unchanged(skout,sizeof(skout))));
    CHECK(op!=1 || unchanged(ctout,sizeof(ctout)));
    CHECK(op==0 || unchanged(out,64));tested++;
   } else CHECK(rc==0);
  }
 }
 printf("Mito: 22 deterministic rejection cases including high padding bits, %u hash/DRNG faults, length/RNG guards, independent ring product passed\n",tested);
 return 0;
}

