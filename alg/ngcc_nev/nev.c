/* NEV-R1 / NEV_512_1409_ICCS, from the NGCC submission mirrored at
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043, kem-25.
 * Preserve its explicit rejection and Hash/Hash2 byte domains. The PKE
 * and ring operators are shared with NEV-AKE-R1. Proof gaps remain. */
#include "internal.h"
#include "ngcc/nev_r1.h"
#include "ngcc/auxfunc.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>

int pqc_nev_kem_keypair_with_rng(uint8_t *pk,size_t pklen,uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    if (!pk || !sk || pklen!=672 || sklen!=1360) return -1;
    pqc_ngcc_rng random;
    uint8_t p[672],s[1360];
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if (!rc) rc=pqc_nev_r1_pke_keypair(p,s,&random);
    if (!rc) {
        memcpy(s+672,p,672);
        rc=pseudoXOF(128,p,672*8,s+1344);
    }
    if (!rc) {memcpy(pk,p,672);memcpy(sk,s,1360);}
    else {memset(pk,0,672);pqc_secure_clear(sk,1360);}
    pqc_ngcc_rng_clear(&random);
    pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));
    return rc ? -1 : 0;
}

int pqc_nev_kem_encaps_with_rng(uint8_t *ct,size_t ctlen,uint8_t *ss,size_t sslen,const uint8_t *pk,size_t pklen,pqc_rng_func rng,void *ctx)
{
    if (!ct || !ss || !pk || ctlen!=672 || sslen!=16 || pklen!=672) return -1;
    if (!pqc_nev_r1_poly_canonical(pk)) return -1;
    pqc_ngcc_rng random;
    uint8_t input[32],kr[32],c[672];
    int rc=pqc_ngcc_rng_init(&random,rng,ctx);
    if (!rc) rc=pqc_ngcc_rng_bytes(&random,input,16);
    if (!rc) rc=pseudoXOF(128,pk,672*8,input+16);
    if (!rc) rc=sm3hash(256,input,32*8,kr);
    if (!rc) rc=pqc_nev_r1_pke_encrypt(c,input,pk,kr+16);
    if (!rc) {memcpy(ct,c,672);memcpy(ss,kr,16);}
    else {memset(ct,0,672);pqc_secure_clear(ss,16);}
    pqc_ngcc_rng_clear(&random);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(kr,sizeof(kr));pqc_secure_clear(c,sizeof(c));
    return rc ? -1 : 0;
}

int pqc_nev_kem_decaps_checked(uint8_t *ss,size_t sslen,const uint8_t *ct,size_t ctlen,const uint8_t *sk,size_t sklen)
{
    if (!ss || !ct || !sk || sslen!=16 || ctlen!=672 || sklen!=1360) return -1;
    uint8_t input[32],kr[32],expected[672];
    int rc=-1;
    if (!pqc_nev_r1_poly_canonical(ct) || !pqc_nev_r1_poly_canonical(sk) ||
        !pqc_nev_r1_poly_canonical(sk+672)) goto cleanup;
    pqc_nev_r1_pke_decrypt(input,ct,sk);
    memcpy(input+16,sk+1344,16);
    if (sm3hash(256,input,32*8,kr) ||
        pqc_nev_r1_pke_encrypt(expected,input,sk+672,kr+16)) goto cleanup;
    if (!pqc_ct_equal(ct,expected,672)) goto cleanup;
    memcpy(ss,kr,16);
    rc=0;
cleanup:
    if (rc) pqc_secure_clear(ss,16);
    pqc_secure_clear(input,sizeof(input));pqc_secure_clear(kr,sizeof(kr));
    pqc_secure_clear(expected,sizeof(expected));
    return rc;
}

static int keypair(uint8_t *pk,uint8_t *sk)
{return pqc_nev_kem_keypair_with_rng(pk,672,sk,1360,NULL,NULL);}
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk)
{return pqc_nev_kem_encaps_with_rng(ct,672,ss,16,pk,672,NULL,NULL);}
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk)
{return pqc_nev_kem_decaps_checked(ss,16,ct,672,sk,1360);}
const pqc_kem *pqc_ngcc_nev_algorithm(void)
{
    static const pqc_kem algorithm={"NEV-R1",672,1360,672,16,keypair,encaps,decaps};
    return &algorithm;
}
