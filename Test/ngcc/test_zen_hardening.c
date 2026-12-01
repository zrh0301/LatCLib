#include "../../alg/ngcc_zen/internal.h"
#include "../../alg/ngcc_zen/reference/poly.h"
#include "ngcc/drng.h"
#include "ngcc/auxfunc.h"
#include "poly/gf2x.h"
#include <string.h>
#include <stdio.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"ZEN line %d\n",__LINE__);return 1;}}while(0)
static unsigned call,fail,zero_xof,xof_calls;
int __real_sm3hash(unsigned long long,const unsigned char*,unsigned long long,unsigned char*);
int __real_pseudohash(unsigned long long,const unsigned char*,unsigned long long,unsigned char*);
int __real_pseudoXOF(unsigned long long,const unsigned char*,unsigned long long,unsigned char*);
int __real_pqc_gf2x_mul_cyclic(uint64_t*,const uint64_t*,const uint64_t*,size_t,uint64_t*,size_t);
int __wrap_sm3hash(unsigned long long n,const unsigned char*m,unsigned long long l,unsigned char*out)
{if(++call==fail)return -1;return __real_sm3hash(n,m,l,out);}
int __wrap_pseudohash(unsigned long long n,const unsigned char*m,unsigned long long l,unsigned char*out)
{if(++call==fail)return -1;return __real_pseudohash(n,m,l,out);}
int __wrap_pseudoXOF(unsigned long long n,const unsigned char*m,unsigned long long l,unsigned char*out)
{++xof_calls;if(++call==fail)return -1;if(zero_xof){memset(out,0,(size_t)n/8);return 0;}return __real_pseudoXOF(n,m,l,out);}
int __wrap_pqc_gf2x_mul_cyclic(uint64_t*out,const uint64_t*a,const uint64_t*b,size_t n,uint64_t*w,size_t wn)
{if(++call==fail)return -1;return __real_pqc_gf2x_mul_cyclic(out,a,b,n,w,wn);}
static int rng(void *ctx,uint8_t*out,size_t n){return get_random_number(ctx,out,(unsigned long long)n*8);}
static int bad_rng(void *ctx,uint8_t*out,size_t n){(void)ctx;memset(out,0x73,n);return -1;}
static int all(const uint8_t*p,size_t n,uint8_t x){for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1;}
int main(void)
{
 uint8_t pk[615],sk[1303],ct[512],ss[16],got[16],seed[64]={3};DRNG_ctx drng;
 CHECK(!init_random_number(&drng,seed,64));
 CHECK(!pqc_zen_keypair_with_rng(pk,615,sk,1303,rng,&drng));
 CHECK(!pqc_zen_encaps_with_rng(ct,512,ss,16,pk,615,rng,&drng));
 CHECK(!pqc_zen_decaps_checked(got,16,ct,512,sk,1303)&&!memcmp(ss,got,16));
 for(unsigned i=0;i<512;++i){uint8_t zc[528],expected[32];ct[i]^=1;
  memcpy(zc,sk+1287,16);memcpy(zc+16,ct,512);CHECK(!sm3hash(256,zc,528*8,expected));
  CHECK(!pqc_zen_decaps_checked(got,16,ct,512,sk,1303)&&!memcmp(got,expected,16));ct[i]^=1;}
 memset(got,0x55,16);CHECK(pqc_zen_decaps_checked(got,16,ct,511,sk,1303)&&all(got,16,0x55));
 CHECK(pqc_zen_decaps_checked(got,16,NULL,512,sk,1303)&&all(got,16,0x55));
 CHECK(pqc_zen_encaps_with_rng(ct,511,got,16,pk,615,rng,&drng)&&all(got,16,0x55));
 CHECK(pqc_zen_keypair_with_rng(pk,614,sk,1303,rng,&drng));
 /* Independent inverse/product oracle over the binary cyclic ring. */
 for(unsigned t=0;t<32;++t){int16_t a[128],b[128];unsigned parity=0;
  for(unsigned i=0;i<128;++i){a[i]=(int16_t)((i*i+7*i+t)>>(i%5)&1);parity^=a[i];}
  a[0]^=(int16_t)(parity^1);CHECK(!pqc_zen_FastInversion(b,a));
  for(unsigned k=0;k<128;++k){unsigned v=0;for(unsigned i=0;i<128;++i)v^=(unsigned)(a[i]&b[(k+128-i)%128]);CHECK(v==(k==0));}}
 unsigned total=0;
 for(unsigned op=0;op<3;++op){
  uint8_t p[615],s[1303],c[512],k[16];unsigned points;
  fail=0;call=0;CHECK(!init_random_number(&drng,seed,64));
  int rc=op==0?pqc_zen_keypair_with_rng(p,615,s,1303,rng,&drng):op==1?pqc_zen_encaps_with_rng(c,512,k,16,pk,615,rng,&drng):pqc_zen_decaps_checked(k,16,ct,512,sk,1303);
  CHECK(!rc);points=call;
  for(unsigned point=1;point<=points;++point){
   memset(p,0x55,615);memset(s,0x55,1303);memset(c,0x55,512);memset(k,0x55,16);
   CHECK(!init_random_number(&drng,seed,64));call=0;fail=point;
   rc=op==0?pqc_zen_keypair_with_rng(p,615,s,1303,rng,&drng):op==1?pqc_zen_encaps_with_rng(c,512,k,16,pk,615,rng,&drng):pqc_zen_decaps_checked(k,16,ct,512,sk,1303);
   CHECK(rc);CHECK(op==0?(all(p,615,0)&&all(s,1303,0)):op==1?(all(c,512,0)&&all(k,16,0)):all(k,16,0));++total;
  }
 }
 fail=0;zero_xof=1;xof_calls=0;CHECK(!init_random_number(&drng,seed,64));
 CHECK(pqc_zen_keypair_with_rng(pk,615,sk,1303,rng,&drng)&&xof_calls==256&&all(pk,615,0)&&all(sk,1303,0));zero_xof=0;
 CHECK(pqc_zen_keypair_with_rng(pk,615,sk,1303,bad_rng,NULL)&&all(pk,615,0)&&all(sk,1303,0));
 CHECK(pqc_zen_encaps_with_rng(ct,512,ss,16,pk,615,bad_rng,NULL)&&all(ct,512,0)&&all(ss,16,0));
 CHECK(!pqc_ngcc_zen_algorithm()->keypair(pk,sk));
 CHECK(!pqc_ngcc_zen_algorithm()->encaps(ct,ss,pk));
 CHECK(!pqc_ngcc_zen_algorithm()->decaps(got,ct,sk)&&!memcmp(got,ss,16));
 printf("ZEN: 512 rejection cases, binary inverse oracle, %u primitive faults, RNG guards and bounded retry passed\n",total);
 return 0;
}
