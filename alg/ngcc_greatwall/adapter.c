#include "internal.h"
#include "reference/faest.h"
#include "ngcc/rng.h"
#include "util/secure_clear.h"
#include <string.h>
#define MSG_MAX (UINT64_C(1)<<60)
int pqc_ngcc_greatwall_keypair_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func cb,void *v) {
    if(!pk||!sk||pn!=50||sn!=50)return -1;
    pqc_ngcc_rng rng={0};greatwall_operation op={0};int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,v))goto end;
    for(unsigned tries=0;tries<1024;++tries){
        if(pqc_ngcc_rng_bytes(&rng,sk,50))break;
        sk[24]&=31;sk[49]&=31;
        if(faest_pubkey(&op,pk,sk)){if(!op.failed)rc=0;break;}
        if(op.failed)break;
    }
end:
    pqc_ngcc_rng_clear(&rng);
    if(rc){pqc_secure_clear(pk,50);pqc_secure_clear(sk,50);}return rc;
}
int pqc_ngcc_greatwall_signature_rng(uint8_t *sig,size_t cap,size_t *sn,const uint8_t *m,size_t n,const uint8_t *sk,size_t kn,pqc_rng_func cb,void *v) {
    if(!sig||!sn||!sk||(!m&&n)||cap<8012||kn!=50||n>MSG_MAX)return -1;
    *sn=0;pqc_ngcc_rng rng={0};greatwall_operation op={0};uint8_t seed[24]={0};int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,v)||pqc_ngcc_rng_bytes(&rng,seed,24))goto end;
    if(faest_sign(&op,sig,m,n,sk,seed,24)&&!op.failed){*sn=8012;rc=0;}
end:
    pqc_secure_clear(seed,sizeof(seed));pqc_ngcc_rng_clear(&rng);
    if(rc)pqc_secure_clear(sig,8012);
    return rc;
}
int pqc_ngcc_greatwall_verify(const uint8_t *sig,size_t sn,const uint8_t *m,size_t n,const uint8_t *pk,size_t pn) {
    if(!sig||!pk||(!m&&n)||sn!=8012||pn!=50||n>MSG_MAX)return -1;
    greatwall_operation op={0};return faest_verify(&op,sig,m,n,pk)&&!op.failed?0:-1;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_ngcc_greatwall_keypair_rng(pk,50,sk,50,NULL,NULL);}
static int sign_message(uint8_t *sm,size_t *sn,const uint8_t *m,size_t n,const uint8_t *sk){
    if(!sm||!sn||n>SIZE_MAX-8012)return -1;
    size_t produced=0;
    if(pqc_ngcc_greatwall_signature_rng(sm,8012,&produced,m,n,sk,50,NULL,NULL)){*sn=0;return -1;}
    if(n)memcpy(sm+produced,m,n);
    *sn=produced+n;return 0;
}
static int open_message(uint8_t *m,size_t *n,const uint8_t *sm,size_t sn,const uint8_t *pk){
    if(!m||!n||!sm||sn<8012)return -1;
    const size_t len=sn-8012;
    if(pqc_ngcc_greatwall_verify(sm,8012,sm+8012,len,pk,50)){*n=0;return -1;}
    if(len)memcpy(m,sm+8012,len);
    *n=len;return 0;
}
const pqc_signature *pqc_ngcc_greatwall_algorithm(void){
    static const pqc_signature a={"GreatWall192f-SHAKE256",50,50,8012,keypair,sign_message,open_message};return &a;
}
