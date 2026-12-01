#include "internal.h"
#include "util/secure_clear.h"
#include <string.h>
typedef struct {uint32_t magic,role,phase;uint8_t own[PQC_CRETAKE_SK],peer[PQC_CRETAKE_PK],transient[PQC_CRETAKE_STA];} session;
enum {MAGIC=0x43524554};
static void clear(void *state,size_t n)
{if(state)pqc_secure_clear(state,n<sizeof(session)?n:sizeof(session));}
static int keypair(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn)
{if(pn<PQC_CRETAKE_PK||sn<PQC_CRETAKE_SK)return -1;return pqc_cretake_keypair_with_rng(pk,PQC_CRETAKE_PK,sk,PQC_CRETAKE_SK,NULL,NULL);}
static int init(void *state,size_t n,pqc_kex_role role,const uint8_t *sk,size_t sn,const uint8_t *pk,size_t pn,const uint8_t *ida,size_t an,const uint8_t *idb,size_t bn)
{
    clear(state,n);
    if(!state||n<sizeof(session)||!sk||sn!=PQC_CRETAKE_SK||!pk||pn!=PQC_CRETAKE_PK||ida||an||idb||bn||
       (role!=PQC_KEX_INITIATOR&&role!=PQC_KEX_RESPONDER)||!pqc_plac_public_canonical(pk)||!pqc_plac_secret_valid(sk))return -1;
    session local={0};local.magic=MAGIC;local.role=(uint32_t)role;
    memcpy(local.own,sk,PQC_CRETAKE_SK);memcpy(local.peer,pk,PQC_CRETAKE_PK);memcpy(state,&local,sizeof local);
    pqc_secure_clear(&local,sizeof local);return 0;
}
int pqc_cretake_step_with_rng(void *state,size_t n,const uint8_t *input,size_t inlen,uint8_t *output,size_t outcap,size_t *outlen,uint8_t *key,size_t keycap,size_t *keylen,pqc_rng_func cb,void *ctx)
{
    session local;uint8_t message[PQC_CRETAKE_M1],secret[PQC_CRETAKE_SS];pqc_ngcc_rng rng={0};int rc=PQC_KEX_ERROR;size_t used=0;
    if(outlen)*outlen=0;
    if(keylen)*keylen=0;
    if(!state||n<sizeof(session)||!outlen||!keylen)goto cleanup;
    memcpy(&local,state,sizeof local);
    if(local.magic!=MAGIC||local.role>1||local.phase>1||(local.role==1&&local.phase!=0))goto cleanup;
    if(local.role==0&&local.phase==0){
        if(input||inlen||!output||outcap<PQC_CRETAKE_M1)goto cleanup;
        if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_cretake_pass1(message,local.transient,local.own,local.peer,&rng))goto cleanup;
        used=PQC_CRETAKE_M1;local.phase=1;rc=PQC_KEX_MORE;
    }else if(local.role==1){
        if(!input||inlen!=PQC_CRETAKE_M1||!output||outcap<PQC_CRETAKE_M2||!key||keycap<PQC_CRETAKE_SS)goto cleanup;
        if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_cretake_pass2(message,secret,local.own,local.peer,input,&rng))goto cleanup;
        used=PQC_CRETAKE_M2;rc=PQC_KEX_DONE;
    }else{
        if(!input||inlen!=PQC_CRETAKE_M2||!key||keycap<PQC_CRETAKE_SS)goto cleanup;
        if(pqc_cretake_derive(secret,local.own,local.peer,input,local.transient))goto cleanup;
        rc=PQC_KEX_DONE;
    }
    if(used)memcpy(output,message,used);
    *outlen=used;
    if(rc==PQC_KEX_DONE){memcpy(key,secret,sizeof secret);*keylen=sizeof secret;}
    else memcpy(state,&local,sizeof local);
cleanup:
    if(rc!=PQC_KEX_MORE)clear(state,n);
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(&local,sizeof local);pqc_secure_clear(message,sizeof message);pqc_secure_clear(secret,sizeof secret);return rc;
}
static int step(void *s,size_t n,const uint8_t *i,size_t in,uint8_t *o,size_t cap,size_t *on,uint8_t *k,size_t kc,size_t *kn)
{return pqc_cretake_step_with_rng(s,n,i,in,o,cap,on,k,kc,kn,NULL,NULL);}
const pqc_kex *pqc_ngcc_cretake_algorithm(void)
{
    static const pqc_kex a={"CreTAKE-K2K-PLAC512Star-fixed",2522,6682,128,0,sizeof(session),2,{5492,5428,0,0},keypair,init,step,clear};
    return &a;
}
