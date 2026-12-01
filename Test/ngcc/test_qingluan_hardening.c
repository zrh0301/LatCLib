#include "internal.h"
#include "reference/hash.h"
#include "reference/sign.h"
#include "core/pqc_signature.h"
#include "ngcc/drng.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"QingLuan contract line %d\n",__LINE__);return 1;}}while(0)
static unsigned mode,at,calls;
static int hit(unsigned m){return mode==m && ++calls==at;}
void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n){return hit(1)?NULL:__real_malloc(n);}
int __real_sm3_init(sm3_ctx *s);
int __wrap_sm3_init(sm3_ctx *s){return hit(2)?0:__real_sm3_init(s);}
int __real_sm3_update(sm3_ctx *s,const void *p,size_t n);
int __wrap_sm3_update(sm3_ctx *s,const void *p,size_t n){return hit(3)?0:__real_sm3_update(s,p,n);}
int __real_sm3_final(uint8_t *o,sm3_ctx *s);
int __wrap_sm3_final(uint8_t *o,sm3_ctx *s){return hit(4)?0:__real_sm3_final(o,s);}
static int drng(void *p,uint8_t *out,size_t n){return get_random_number(p,out,n*8);}
static int failed_rng(void *p,uint8_t *out,size_t n){(void)p;memset(out,0xa5,n);return -1;}
static int all(const void *p,size_t n,unsigned char v){const unsigned char *b=p;for(size_t i=0;i<n;i++)if(b[i]!=v)return 0;return 1;}
int main(void){
 uint8_t pk[QINGLUAN_PK_BYTES],sk[QINGLUAN_SK_BYTES],sig[QINGLUAN_SIG_BYTES],bad[QINGLUAN_SIG_BYTES],kp[QINGLUAN_PK_BYTES],ks[QINGLUAN_SK_BYTES];
 uint8_t seed[64]={0},msg[79];DRNG_ctx rng;size_t len=0;memset(msg,0x29,sizeof(msg));
 CHECK(!init_random_number(&rng,seed,sizeof(seed)));
 CHECK(!pqc_ngcc_qingluan_keypair_rng(pk,sizeof(pk),sk,sizeof(sk),drng,&rng));
 CHECK(!pqc_ngcc_qingluan_signature_rng(sig,sizeof(sig),&len,msg,sizeof(msg),sk,sizeof(sk),drng,&rng) && len==sizeof(sig));
 CHECK(!pqc_ngcc_qingluan_verify(sig,len,msg,sizeof(msg),pk,sizeof(pk)));
 /* Every signature section, altered message/key, exact lengths and NULL/huge inputs. */
 const size_t pos[]={0,31,32,63,64,95,SIG_OFF_PATH,SIG_OFF_PROOF,SIG_OFF_RESP,QINGLUAN_SIG_BYTES-1};
 for(unsigned i=0;i<sizeof(pos)/sizeof(pos[0]);i++){memcpy(bad,sig,sizeof(sig));bad[pos[i]]^=1;CHECK(pqc_ngcc_qingluan_verify(bad,len,msg,sizeof(msg),pk,sizeof(pk)));}
 msg[78]^=1;CHECK(pqc_ngcc_qingluan_verify(sig,len,msg,sizeof(msg),pk,sizeof(pk)));msg[78]^=1;
 memcpy(kp,pk,sizeof(pk));kp[0]^=1;CHECK(pqc_ngcc_qingluan_verify(sig,len,msg,sizeof(msg),kp,sizeof(kp)));
 CHECK(pqc_ngcc_qingluan_verify(sig,len-1,msg,sizeof(msg),pk,sizeof(pk)));CHECK(pqc_ngcc_qingluan_verify(sig,len+1,msg,sizeof(msg),pk,sizeof(pk)));
 CHECK(pqc_ngcc_qingluan_verify(sig,len,msg,sizeof(msg),pk,sizeof(pk)-1));CHECK(pqc_ngcc_qingluan_verify(sig,len,NULL,1,pk,sizeof(pk)));
 CHECK(pqc_ngcc_qingluan_verify(sig,len,msg,SIZE_MAX,pk,sizeof(pk)));
 memset(kp,0xa5,sizeof(kp));memset(ks,0xa5,sizeof(ks));CHECK(pqc_ngcc_qingluan_keypair_rng(kp,sizeof(kp)-1,ks,sizeof(ks),drng,&rng));CHECK(all(kp,sizeof(kp),0xa5)&&all(ks,sizeof(ks),0xa5));
 memset(bad,0xa5,sizeof(bad));len=99;CHECK(pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad)-1,&len,msg,sizeof(msg),sk,sizeof(sk),drng,&rng));CHECK(len==99&&all(bad,sizeof(bad),0xa5));
 CHECK(pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,msg,sizeof(msg),sk,sizeof(sk)-1,drng,&rng));
 CHECK(pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,msg,SIZE_MAX,sk,sizeof(sk),drng,&rng));
 /* Canonical syndrome/response field elements and trailing pad bits. */
 memcpy(kp,pk,sizeof(pk));kp[sizeof(kp)-1]|=0x80;CHECK(pqc_ngcc_qingluan_verify(sig,sizeof(sig),msg,sizeof(msg),kp,sizeof(kp)));
 memcpy(kp,pk,sizeof(pk));kp[PARAM_KEYSEED_BYTES]|=0x7f;CHECK(pqc_ngcc_qingluan_verify(sig,sizeof(sig),msg,sizeof(msg),kp,sizeof(kp)));
 const size_t pads[]={SIG_OFF_RESP+QINGLUAN_Y_BYTES-1,SIG_OFF_RESP+QINGLUAN_Y_BYTES+QINGLUAN_V_BYTES-1};
 for(unsigned i=0;i<2;i++){memcpy(bad,sig,sizeof(sig));bad[pads[i]]|=0x80;CHECK(pqc_ngcc_qingluan_verify(bad,sizeof(bad),msg,sizeof(msg),pk,sizeof(pk)));}
 memcpy(bad,sig,sizeof(sig));bad[SIG_OFF_RESP]|=0x7f;CHECK(pqc_ngcc_qingluan_verify(bad,sizeof(bad),msg,sizeof(msg),pk,sizeof(pk)));
 memcpy(bad,sig,sizeof(sig));bad[SIG_OFF_RESP+QINGLUAN_Y_BYTES]|=7;CHECK(pqc_ngcc_qingluan_verify(bad,sizeof(bad),msg,sizeof(msg),pk,sizeof(pk)));
 /* All direct allocation positions, and early/middle/late shared hash failures. */
 unsigned failures=0;
 for(unsigned operation=0;operation<3;operation++)for(unsigned kind=1;kind<=4;kind++){
  DRNG_ctx saved=rng;mode=kind;at=~0u;calls=0;len=0;
  int rc=operation==0?pqc_ngcc_qingluan_keypair_rng(kp,sizeof(kp),ks,sizeof(ks),drng,&rng):operation==1?pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,msg,sizeof(msg),sk,sizeof(sk),drng,&rng):pqc_ngcc_qingluan_verify(sig,sizeof(sig),msg,sizeof(msg),pk,sizeof(pk));
  CHECK(rc==0);unsigned count=calls;
  for(unsigned j=1;j<=count;j++){
   if(kind!=1 && j!=1 && j!=count/2 && j!=count)continue;
   rng=saved;mode=kind;at=j;calls=0;len=99;memset(kp,0xa5,sizeof(kp));memset(ks,0xa5,sizeof(ks));memset(bad,0xa5,sizeof(bad));
   rc=operation==0?pqc_ngcc_qingluan_keypair_rng(kp,sizeof(kp),ks,sizeof(ks),drng,&rng):operation==1?pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,msg,sizeof(msg),sk,sizeof(sk),drng,&rng):pqc_ngcc_qingluan_verify(sig,sizeof(sig),msg,sizeof(msg),pk,sizeof(pk));
   mode=0;if(!rc)fprintf(stderr,"fault op=%u kind=%u at=%u calls=%u count=%u\n",operation,kind,j,calls,count);CHECK(rc!=0);if(operation==0)CHECK(all(kp,sizeof(kp),0)&&all(ks,sizeof(ks),0));if(operation==1)CHECK(len==0&&all(bad,sizeof(bad),0));failures++;
  }
 }
 mode=0;CHECK(pqc_ngcc_qingluan_keypair_rng(kp,sizeof(kp),ks,sizeof(ks),failed_rng,NULL));CHECK(all(kp,sizeof(kp),0)&&all(ks,sizeof(ks),0));
 CHECK(pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,msg,sizeof(msg),sk,sizeof(sk),failed_rng,NULL));CHECK(len==0&&all(bad,sizeof(bad),0));
 CHECK(!pqc_ngcc_qingluan_signature_rng(bad,sizeof(bad),&len,NULL,0,sk,sizeof(sk),drng,&rng));CHECK(!pqc_ngcc_qingluan_verify(bad,len,NULL,0,pk,sizeof(pk)));
 printf("QingLuan contracts, canonical encodings, negative sections, zero-length and %u injected failures passed\n",failures+2);return 0;}
