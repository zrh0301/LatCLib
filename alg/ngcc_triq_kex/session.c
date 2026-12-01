#include "internal.h"
#include "ngcc/triq128.h"
#include "util/secure_clear.h"
#include <string.h>

typedef struct {
    uint32_t magic,role,phase;
    uint8_t own[2134],peer[2054],transient[8258];
} session;
enum { MAGIC=0x54524951 };
static void clear(void *state,size_t n)
{if(state)pqc_secure_clear(state,n<sizeof(session)?n:sizeof(session));}
static int keypair(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn)
{
    if(pn<2054||sn<2134)return -1;
    return pqc_triq_kex_keypair_with_rng(pk,2054,sk,2134,NULL,NULL);
}
static int init(void *state,size_t n,pqc_kex_role role,const uint8_t *sk,size_t sn,const uint8_t *pk,size_t pn,const uint8_t *ida,size_t an,const uint8_t *idb,size_t bn)
{
    clear(state,n);
    if(!state||n<sizeof(session)||!sk||sn!=2134||!pk||pn!=2054||!ida||an!=4||!idb||bn!=4||
       memcmp(ida,"ID_A",4)||memcmp(idb,"ID_B",4)||(role!=PQC_KEX_INITIATOR&&role!=PQC_KEX_RESPONDER)||
       !pqc_triq128_public_canonical(sk)||!pqc_triq128_public_canonical(pk))return -1;
    session local={0};local.magic=MAGIC;local.role=(uint32_t)role;
    memcpy(local.own,sk,2134);memcpy(local.peer,pk,2054);memcpy(state,&local,sizeof(local));
    pqc_secure_clear(&local,sizeof(local));return 0;
}
int pqc_triq_kex_step_with_rng(void *state,size_t n,const uint8_t *input,size_t inlen,uint8_t *output,size_t outcap,size_t *outlen,uint8_t *key,size_t keycap,size_t *keylen,pqc_rng_func cb,void *ctx)
{
    session local;uint8_t message[8180],secret[16];pqc_ngcc_rng rng={0};int rc=PQC_KEX_ERROR;size_t used=0;
    if(outlen)*outlen=0;
    if(keylen)*keylen=0;
    if(!state||n<sizeof(session)||!outlen||!keylen)goto cleanup;
    memcpy(&local,state,sizeof(local));
    if(local.magic!=MAGIC||local.role>1||local.phase>1||(local.role==1&&local.phase!=0))goto cleanup;
    if(local.role==0&&local.phase==0) {
        if(input||inlen||!output||outcap<6148)goto cleanup;
        if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_triq_kex_pass1(message,local.transient,local.own,local.peer,&rng))goto cleanup;
        used=6148;local.phase=1;rc=PQC_KEX_MORE;
    } else if(local.role==1) {
        if(!input||inlen!=6148||!output||outcap<8180||!key||keycap<16)goto cleanup;
        if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_triq_kex_pass2(message,local.transient,local.own,local.peer,input,&rng)||
           pqc_triq_kex_derive_b(secret,local.own,local.peer,input,local.transient))goto cleanup;
        used=8180;rc=PQC_KEX_DONE;
    } else {
        if(!input||inlen!=8180||!key||keycap<16)goto cleanup;
        if(pqc_triq_kex_derive_a(secret,local.own,local.peer,input,local.transient))goto cleanup;
        rc=PQC_KEX_DONE;
    }
    if(used)memcpy(output,message,used);
    *outlen=used;
    if(rc==PQC_KEX_DONE){memcpy(key,secret,16);*keylen=16;}
    else memcpy(state,&local,sizeof(local));
cleanup:
    if(rc!=PQC_KEX_MORE)clear(state,n);
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(&local,sizeof(local));
    pqc_secure_clear(message,sizeof(message));pqc_secure_clear(secret,sizeof(secret));return rc;
}
static int step(void *s,size_t n,const uint8_t *i,size_t in,uint8_t *o,size_t cap,size_t *on,uint8_t *k,size_t kc,size_t *kn)
{return pqc_triq_kex_step_with_rng(s,n,i,in,o,cap,on,k,kc,kn,NULL,NULL);}
const pqc_kex *pqc_ngcc_triq_kex_algorithm(void)
{
    static const pqc_kex algorithm={"TriQ-KEX-128",2054,2134,16,4,sizeof(session),2,{6148,8180,0,0},keypair,init,step,clear};
    return &algorithm;
}
