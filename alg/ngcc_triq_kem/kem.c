#include "internal.h"
#include "ngcc/triq128.h"
#include "util/secure_clear.h"
#include <string.h>

int pqc_triq_kem_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func cb,void *ctx)
{
    if(!pk||!sk||pn!=2054||sn!=2102)return -1;
    pqc_ngcc_rng rng;uint8_t seed[16],p[2054],s[2102];int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_triq128_rng_expand(&rng,seed,16)||pqc_triq128_keypair_seed(0,p,s,seed))goto cleanup;
    memcpy(pk,p,sizeof(p));memcpy(sk,s,sizeof(s));rc=0;
cleanup:
    if(rc){memset(pk,0,2054);pqc_secure_clear(sk,2102);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(seed,sizeof(seed));
    pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc;
}
int pqc_triq_kem_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t kn,const uint8_t *pk,size_t pn,pqc_rng_func cb,void *ctx)
{
    if(!ct||!ss||!pk||cn!=4086||kn!=16||pn!=2054)return -1;
    pqc_ngcc_rng rng;uint8_t coins[48],c[4086],k[16];int rc=-1;
    if(pqc_ngcc_rng_init(&rng,cb,ctx)||pqc_triq128_rng_expand(&rng,coins,48)||pqc_triq128_encaps_coins(0,c,k,pk,coins))goto cleanup;
    memcpy(ct,c,sizeof(c));memcpy(ss,k,sizeof(k));rc=0;
cleanup:
    if(rc){memset(ct,0,4086);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&rng);pqc_secure_clear(coins,sizeof(coins));
    pqc_secure_clear(c,sizeof(c));pqc_secure_clear(k,sizeof(k));return rc;
}
int pqc_triq_kem_decaps_checked(uint8_t *ss,size_t kn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn)
{
    if(!ss||!ct||!sk||kn!=16||cn!=4086||sn!=2102)return -1;
    uint8_t key[16];int rc=pqc_triq128_decaps(0,key,ct,sk,0);
    if(!rc)memcpy(ss,key,16);else pqc_secure_clear(ss,16);
    pqc_secure_clear(key,sizeof(key));return rc;
}
static int keypair(uint8_t *p,uint8_t *s){return pqc_triq_kem_keypair_with_rng(p,2054,s,2102,NULL,NULL);}
static int encaps(uint8_t *c,uint8_t *k,const uint8_t *p){return pqc_triq_kem_encaps_with_rng(c,4086,k,16,p,2054,NULL,NULL);}
static int decaps(uint8_t *k,const uint8_t *c,const uint8_t *s){return pqc_triq_kem_decaps_checked(k,16,c,4086,s,2102);}
const pqc_kem *pqc_ngcc_triq_kem_algorithm(void)
{
    static const pqc_kem algorithm={"TriQ-KEM-128",2054,2102,4086,16,keypair,encaps,decaps};return &algorithm;
}
