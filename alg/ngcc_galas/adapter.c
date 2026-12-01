/* Selected submission reference encoding, with API randomness and full-width
 * message lengths repaired. Complete published strict KAT remains unchanged. */
#include "internal.h"
#include "reference/SIG_AlgorithmInstance.h"
#include "ngcc/rng.h"
#include "util/secure_clear.h"
#include <string.h>
#define MSG_MAX (UINT64_C(1)<<60)
int pqc_ngcc_galas_keypair_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func callback,void *ctx) {
    if(!pk||!sk||pn!=40||sn!=40)return -1;
    pqc_ngcc_rng rng={0};unsigned long long a=0,b=0;
    int rc=pqc_ngcc_rng_init(&rng,callback,ctx);
    if(!rc)rc=sig_keygen(&rng,pk,&a,sk,&b);
    if(!rc&&(a!=40||b!=40))rc=-1;
    if(rc){pqc_secure_clear(pk,pn);pqc_secure_clear(sk,sn);}
    pqc_ngcc_rng_clear(&rng);return rc?-1:0;
}
int pqc_ngcc_galas_signature(uint8_t *sig,size_t cap,size_t *slen,const uint8_t *m,size_t n,const uint8_t *sk,size_t sn) {
    if(!sig||!slen||!sk||(!m&&n)||cap<5964||sn!=40||n>MSG_MAX)return -1;
    *slen=0;galas_operation op={0};unsigned long long produced=0;
    int rc=sig_sign(&op,(uint8_t*)sk,sn,(uint8_t*)m,n,sig,&produced);
    if(rc||op.failed||produced!=5964){pqc_secure_clear(sig,5964);return -1;}
    *slen=5964;return 0;
}
int pqc_ngcc_galas_verify(const uint8_t *sig,size_t sn,const uint8_t *m,size_t n,const uint8_t *pk,size_t pn) {
    if(!sig||!pk||(!m&&n)||sn!=5964||pn!=40||n>MSG_MAX)return -1;
    galas_operation op={0};int rc=sig_verify(&op,(uint8_t*)pk,pn,(uint8_t*)sig,sn,(uint8_t*)m,n);
    return rc||op.failed?-1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_ngcc_galas_keypair_rng(pk,40,sk,40,NULL,NULL);}
static int sign_message(uint8_t *sm,size_t *smlen,const uint8_t *m,size_t n,const uint8_t *sk) {
    if(!sm||!smlen||n>SIZE_MAX-5964)return -1;
    size_t siglen=0;
    if(pqc_ngcc_galas_signature(sm,5964,&siglen,m,n,sk,40)){*smlen=0;return -1;}
    if(n)memcpy(sm+siglen,m,n);
    *smlen=siglen+n;return 0;
}
static int open_message(uint8_t *m,size_t *n,const uint8_t *sm,size_t sn,const uint8_t *pk) {
    if(!m||!n||!sm||sn<5964)return -1;
    const size_t len=sn-5964;
    if(pqc_ngcc_galas_verify(sm,5964,sm+5964,len,pk,40)){*n=0;return -1;}
    if(len)memcpy(m,sm+5964,len);
    *n=len;return 0;
}
const pqc_signature *pqc_ngcc_galas_algorithm(void) {
    static const pqc_signature a={"Galas-160F-reference",40,40,5964,keypair,sign_message,open_message};return &a;
}
