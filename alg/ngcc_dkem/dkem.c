#include "internal.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
static int encaps_seed(uint8_t ct[800],uint8_t ss[32],const uint8_t pk[800],const uint8_t coins[32])
{
    uint8_t input[64],r[64],raw[32];int rc=-1;
    memcpy(input,coins,32);memcpy(input+32,pk+768,32);
    if(pqc_dkem_xof(r,64,input,64)||pqc_dkem_pke_enc(ct,raw,pk,r)||sm3hash(256,raw,256,ss))goto cleanup;
    for(unsigned i=0;i<32;++i)ct[768+i]=raw[i]^coins[i];
    rc=0;
cleanup:
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(r,sizeof(r));pqc_secure_clear(raw,sizeof(raw));return rc;
}
int pqc_dkem_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    if(!pk||!sk||pklen!=800||sklen!=1600)return -1;
    uint8_t coins[64],p[800],s[1600];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,coins,64);
    if(!rc)rc=pqc_dkem_pke_keypair(p,s,coins);
    if(!rc){memcpy(s+768,p,800);memcpy(s+1568,coins+32,32);memcpy(pk,p,800);memcpy(sk,s,1600);}
    else{memset(pk,0,800);pqc_secure_clear(sk,1600);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc?-1:0;
}
int pqc_dkem_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx)
{
    if(!ct||!ss||!pk||ctlen!=800||sslen!=32||pklen!=800)return -1;
    uint8_t coins[32],c[800],key[32];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,coins,32);
    if(!rc)rc=encaps_seed(c,key,pk,coins);
    if(!rc){memcpy(ct,c,800);memcpy(ss,key,32);}else{memset(ct,0,800);pqc_secure_clear(ss,32);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(c,sizeof(c));pqc_secure_clear(key,sizeof(key));return rc?-1:0;
}
int pqc_dkem_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen)
{
    if(!ss||!ct||!sk||sslen!=32||ctlen!=800||sklen!=1600)return -1;
    uint8_t coins[32],expected[800],key[32],fallback[32],input[64];int rc=-1;
    if(pqc_dkem_pke_dec(coins,ct,sk))goto cleanup;
    for(unsigned i=0;i<32;++i)coins[i]^=ct[768+i];
    if(encaps_seed(expected,key,sk+768,coins))goto cleanup;
    /* Submitted protocol binds only the final32-byte tag in its fallback.
     * Retained for compatibility; no full-ciphertext-binding claim. */
    memcpy(input,sk+1568,32);memcpy(input+32,ct+768,32);
    if(sm3hash(256,input,512,fallback))goto cleanup;
    pqc_ct_select(key,fallback,32,(uint8_t)(1-pqc_ct_equal(ct,expected,800)));memcpy(ss,key,32);rc=0;
cleanup:
    if(rc)pqc_secure_clear(ss,32);
    pqc_secure_clear(coins,sizeof(coins));pqc_secure_clear(expected,sizeof(expected));pqc_secure_clear(key,sizeof(key));
    pqc_secure_clear(fallback,sizeof(fallback));pqc_secure_clear(input,sizeof(input));return rc;
}
static int keypair(uint8_t*p,uint8_t*s){return pqc_dkem_keypair_with_rng(p,800,s,1600,NULL,NULL);}
static int encaps(uint8_t*c,uint8_t*s,const uint8_t*p){return pqc_dkem_encaps_with_rng(c,800,s,32,p,800,NULL,NULL);}
static int decaps(uint8_t*s,const uint8_t*c,const uint8_t*k){return pqc_dkem_decaps_checked(s,32,c,800,k,1600);}
const pqc_kem *pqc_ngcc_dkem_algorithm(void)
{static const pqc_kem a={"DKEM-128-SM3",800,1600,800,32,keypair,encaps,decaps};return &a;}
