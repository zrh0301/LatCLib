#include "internal.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

int pqc_scabbard_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    if(!pk||!sk||pklen!=736||sklen!=1056)return -1;
    uint8_t p[736],s[1056];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_scabbard_pke_keypair(p,s,&random);
    if(!rc){memcpy(s+288,p,736);rc=pqc_scabbard_xof(s+1024,16,p,736);}
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,s+1040,16);
    if(!rc){memcpy(pk,p,736);memcpy(sk,s,1056);}
    else {memset(pk,0,736);pqc_secure_clear(sk,1056);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc?-1:0;
}
int pqc_scabbard_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx)
{
    if(!ct||!ss||!pk||ctlen!=760||sslen!=16||pklen!=736)return -1;
    uint8_t raw[16],in[32],kr[32],c[760],key[16];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,raw,16);
    if(!rc)rc=pqc_scabbard_xof(in,16,raw,16);
    if(!rc)rc=pqc_scabbard_xof(in+16,16,pk,736);
    if(!rc)rc=pqc_scabbard_xof(kr,32,in,32);
    if(!rc)rc=pqc_scabbard_pke_enc(c,in,pk,kr+16);
    if(!rc)rc=pqc_scabbard_xof(kr+16,16,c,760);
    if(!rc)rc=pqc_scabbard_xof(key,16,kr,32);
    if(!rc){memcpy(ct,c,760);memcpy(ss,key,16);}
    else {memset(ct,0,760);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(raw,sizeof(raw));pqc_secure_clear(in,sizeof(in));
    pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));pqc_secure_clear(key,sizeof(key));return rc?-1:0;
}
int pqc_scabbard_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen)
{
    if(!ss||!ct||!sk||sslen!=16||ctlen!=760||sklen!=1056)return -1;
    uint8_t in[32],kr[32],expected[760],key[16];int rc=-1;
    if(pqc_scabbard_pke_dec(in,ct,sk))goto cleanup;
    memcpy(in+16,sk+1024,16);
    if(pqc_scabbard_xof(kr,32,in,32)||pqc_scabbard_pke_enc(expected,in,sk+288,kr+16)||
       pqc_scabbard_xof(kr+16,16,ct,760))goto cleanup;
    pqc_ct_select(kr,sk+1040,16,(uint8_t)(1-pqc_ct_equal(ct,expected,760)));
    if(pqc_scabbard_xof(key,16,kr,32))goto cleanup;
    memcpy(ss,key,16);rc=0;
cleanup:
    if(rc)pqc_secure_clear(ss,16);
    pqc_secure_clear(in,sizeof(in));pqc_secure_clear(kr,sizeof(kr));
    pqc_secure_clear(expected,sizeof(expected));pqc_secure_clear(key,sizeof(key));return rc;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_scabbard_keypair_with_rng(pk,736,sk,1056,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_scabbard_encaps_with_rng(ct,760,ss,16,pk,736,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_scabbard_decaps_checked(ss,16,ct,760,sk,1056);}
const pqc_kem *pqc_ngcc_scabbard_algorithm(void)
{
    static const pqc_kem algorithm={"MORNING-Scabbard128-fixed",736,1056,760,16,keypair,encaps,decaps};return &algorithm;
}
