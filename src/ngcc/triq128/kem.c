/* Adapted from TriQ-KEM-128 (kem-37) and TriQ-KEX-128 (kex-09),
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043. Shared mathematics;
 * each submitted hash and stream suite retains its own byte conventions. */
#include "internal.h"
#include "util/ct.h"
#include <string.h>

int pqc_triq128_keypair_seed(unsigned suite,uint8_t *pk,uint8_t *sk,const uint8_t seed[16])
{
    uint8_t pke_seed[16],sigma[16],dk[16];pqc_triq128_xof ctx;int rc=-1;
    if(suite>1||!pk||!sk||!seed)return -1;
    if(pqc_triq128_xof_init(&ctx,suite,seed,16,1)||pqc_triq128_xof_bytes(&ctx,pke_seed,16)||pqc_triq128_xof_bytes(&ctx,sigma,16))goto cleanup;
    if(pqc_triq128_pke_keypair(suite,pk,dk,pke_seed))goto cleanup;
    memcpy(sk,pk,PQC_TRIQ128_PK);memcpy(sk+PQC_TRIQ128_PK,dk,16);
    memcpy(sk+PQC_TRIQ128_PK+16,sigma,16);memcpy(sk+PQC_TRIQ128_PK+32,seed,16);rc=0;
cleanup:
    pqc_secure_clear(pke_seed,sizeof(pke_seed));pqc_secure_clear(sigma,sizeof(sigma));
    pqc_secure_clear(dk,sizeof(dk));pqc_secure_clear(&ctx,sizeof(ctx));return rc;
}
int pqc_triq128_encaps_coins(unsigned suite,uint8_t *ct,uint8_t *ss,const uint8_t *pk,const uint8_t coins[48])
{
    uint8_t h[16],in[64],kt[32];ciphertext_kem_t c={0};int rc=-1;
    if(suite>1||!ct||!ss||!pk||!coins||!pqc_triq128_public_canonical(pk))return -1;
    if(pqc_triq128_hash(suite,h,16,pk,PQC_TRIQ128_PK,1))goto cleanup;
    memcpy(in,h,16);memcpy(in+16,coins,48);
    if(pqc_triq128_hash(suite,kt,32,in,64,0)||pqc_triq128_pke_enc(suite,&c.c_pke,pk,coins,kt+16))goto cleanup;
    memcpy(c.salt,coins+16,32);pqc_triq128_ct_encode(ct,&c);memcpy(ss,kt,16);rc=0;
cleanup:
    pqc_secure_clear(h,sizeof(h));pqc_secure_clear(in,sizeof(in));pqc_secure_clear(kt,sizeof(kt));
    pqc_secure_clear(&c,sizeof(c));return rc;
}
int pqc_triq128_decaps(unsigned suite,uint8_t *ss,const uint8_t *ct,const uint8_t *sk,int weak)
{
    uint8_t m[16],h[16],in[64],kt[32],fallback[16],jin[16+16+PQC_TRIQ128_CT],encoded[PQC_TRIQ128_CT];
    ciphertext_kem_t c,expected={0};int rc=-1;
    if(suite>1||weak<0||weak>1||(weak&&suite!=PQC_TRIQ128_KEX)||!ss||!ct||!sk||!pqc_triq128_public_canonical(sk))return -1;
    pqc_triq128_ct_decode(&c,ct);
    if(pqc_triq128_pke_dec(suite,m,sk+PQC_TRIQ128_PK,&c.c_pke)||pqc_triq128_hash(suite,h,16,sk,PQC_TRIQ128_PK,1))goto cleanup;
    memcpy(in,h,16);memcpy(in+16,m,16);memcpy(in+32,c.salt,32);
    if(pqc_triq128_hash(suite,kt,32,in,64,0))goto cleanup;
    if(!weak) {
        if(pqc_triq128_pke_enc(suite,&expected.c_pke,sk,m,kt+16))goto cleanup;
        memcpy(expected.salt,c.salt,32);pqc_triq128_ct_encode(encoded,&expected);
        memcpy(jin,h,16);memcpy(jin+16,sk+PQC_TRIQ128_PK+16,16);memcpy(jin+32,ct,PQC_TRIQ128_CT);
        if(pqc_triq128_hash(suite,fallback,16,jin,sizeof(jin),3))goto cleanup;
        pqc_ct_select(kt,fallback,16,(uint8_t)(1-pqc_ct_equal(ct,encoded,PQC_TRIQ128_CT)));
    }
    memcpy(ss,kt,16);rc=0;
cleanup:
    pqc_secure_clear(m,sizeof(m));pqc_secure_clear(h,sizeof(h));pqc_secure_clear(in,sizeof(in));
    pqc_secure_clear(kt,sizeof(kt));pqc_secure_clear(fallback,sizeof(fallback));pqc_secure_clear(jin,sizeof(jin));
    pqc_secure_clear(encoded,sizeof(encoded));pqc_secure_clear(&c,sizeof(c));pqc_secure_clear(&expected,sizeof(expected));return rc;
}
