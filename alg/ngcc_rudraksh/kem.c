#include "internal.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

int pqc_rudraksh_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    if(!pk||!sk||pklen!=880||sklen!=1776)return -1;
    uint8_t p[880],s[1776];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_rudraksh_pke_keypair(p,s,&random);
    if(!rc) {memcpy(s+864,p,880);rc=pseudoXOF(128,p,880*8,s+1744);}
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,s+1760,16);
    if(!rc){memcpy(pk,p,880);memcpy(sk,s,1776);}
    else {memset(pk,0,880);pqc_secure_clear(sk,1776);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc?-1:0;
}

int pqc_rudraksh_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx)
{
    if(!ct||!ss||!pk||ctlen!=912||sslen!=16||pklen!=880)return -1;
    uint8_t in[32],kr[32],c[912];pqc_ngcc_rng random;
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if(!rc)rc=pqc_ngcc_rng_bytes(&random,in,16);
    if(!rc)rc=pseudoXOF(128,pk,880*8,in+16);
    if(!rc)rc=pseudoXOF(256,in,256,kr);
    if(!rc)rc=pqc_rudraksh_pke_enc(c,in,pk,kr+16);
    if(!rc){memcpy(ct,c,912);memcpy(ss,kr,16);}
    else {memset(ct,0,912);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&random);pqc_secure_clear(in,sizeof(in));
    pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));return rc?-1:0;
}

int pqc_rudraksh_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen)
{
    if(!ss||!ct||!sk||sslen!=16||ctlen!=912||sklen!=1776)return -1;
    uint8_t in[32],kr[32],expected[912],fallback_input[928];int rc=-1;
    pqc_rudraksh_pke_dec(in,ct,sk);memcpy(in+16,sk+1744,16);
    if(pseudoXOF(256,in,256,kr)||pqc_rudraksh_pke_enc(expected,in,sk+864,kr+16))goto cleanup;
    memcpy(fallback_input,ct,912);memcpy(fallback_input+912,sk+1760,16);
    if(pseudoXOF(128,fallback_input,sizeof(fallback_input)*8,kr+16))goto cleanup;
    pqc_ct_select(kr,kr+16,16,(uint8_t)(1-pqc_ct_equal(ct,expected,912)));
    memcpy(ss,kr,16);rc=0;
cleanup:
    if(rc)pqc_secure_clear(ss,16);
    pqc_secure_clear(in,sizeof(in));pqc_secure_clear(kr,sizeof(kr));
    pqc_secure_clear(expected,sizeof(expected));pqc_secure_clear(fallback_input,sizeof(fallback_input));return rc;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_rudraksh_keypair_with_rng(pk,880,sk,1776,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk){return pqc_rudraksh_encaps_with_rng(ct,912,ss,16,pk,880,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk){return pqc_rudraksh_decaps_checked(ss,16,ct,912,sk,1776);}
const pqc_kem *pqc_ngcc_rudraksh_algorithm(void)
{
    static const pqc_kem algorithm={"Rudraksh2-128-I",880,1776,912,16,keypair,encaps,decaps};return &algorithm;
}
