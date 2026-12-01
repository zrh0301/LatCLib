/* Mito-1-128 (non-E), kem-23. Source: ngcc-harness
 * 5ce68dffcdac9b5701d28c08fdba81e13341ab64, reference Mito-1-128.
 * Frozen submitted DRNG/hash byte formats are retained (kem-23-2/6).
 * Corrects kem-23-3/4/5 and unchecked sampler allocation. Non-E only;
 * reference fixed-weight rejection sampling is not fully constant-time.
 * Honest baseline is generated independently with the original source;
 * original official archive retrieval returned HTTP 405. */
#include "internal.h"
#include "ngcc/rng.h"
#include "namespace.h"
#include "reference/mito_pke.h"
#include "reference/symmetric.h"
#include "util/ct.h"
#include "util/secure_clear.h"
#include <string.h>
_Static_assert(PUBLIC_KEY_BYTES==PQC_MITO_PK_BYTES && SECRET_KEY_BYTES==PQC_MITO_SK_BYTES &&
 CIPHERTEXT_BYTES==PQC_MITO_CT_BYTES && SHARED_SECRET_BYTES==PQC_MITO_SS_BYTES,"Mito-1-128 only");
int pqc_mito_keypair_with_rng(uint8_t *pk,size_t pn,uint8_t *sk,size_t sn,pqc_rng_func rng,void *ctx) {
 if(!pk||!sk||pn!=PQC_MITO_PK_BYTES||sn!=PQC_MITO_SK_BYTES) return -1;
 pqc_ngcc_rng rs={0};DRNG_ctx expand={0};
 uint8_t seed[SEED_BYTES],pke_seed[SEED_BYTES],sigma[PARAM_K_BYTES];
 uint8_t public_key[PQC_MITO_PK_BYTES],secret_seed[SEED_BYTES];
 int rc=-1;
 if(pqc_ngcc_rng_init(&rs,rng,ctx)||pqc_ngcc_rng_bytes(&rs,seed,sizeof(seed))||
    xof_init(&expand,seed,sizeof(seed))||xof_get_bytes(&expand,pke_seed,sizeof(pke_seed))||
    xof_get_bytes(&expand,sigma,sizeof(sigma))||mito_pke_keygen(public_key,secret_seed,pke_seed)) goto done;
 memcpy(pk,public_key,pn);memcpy(sk,public_key,pn);memcpy(sk+pn,secret_seed,SEED_BYTES);
 memcpy(sk+pn+SEED_BYTES,sigma,PARAM_K_BYTES);memcpy(sk+pn+SEED_BYTES+PARAM_K_BYTES,seed,SEED_BYTES);rc=0;
done:
 pqc_ngcc_rng_clear(&rs);pqc_secure_clear(&expand,sizeof(expand));
 pqc_secure_clear(seed,sizeof(seed));pqc_secure_clear(pke_seed,sizeof(pke_seed));
 pqc_secure_clear(sigma,sizeof(sigma));pqc_secure_clear(secret_seed,sizeof(secret_seed));return rc;
}
int pqc_mito_encaps_with_rng(uint8_t *ct,size_t cn,uint8_t *ss,size_t zn,const uint8_t *pk,size_t pn,pqc_rng_func rng,void *ctx) {
 if(!ct||!ss||!pk||cn!=PQC_MITO_CT_BYTES||zn!=PQC_MITO_SS_BYTES||pn!=PQC_MITO_PK_BYTES) return -1;
 pqc_ngcc_rng rs={0};ciphertext_kem_t cipher={0};
 uint64_t m[PARAM_K_BYTES/8]={0};uint8_t h[SEED_BYTES],kt[SHARED_SECRET_BYTES+SEED_BYTES];int rc=-1;
 if(pqc_ngcc_rng_init(&rs,rng,ctx)||pqc_ngcc_rng_bytes(&rs,(uint8_t*)m,sizeof(m))||
    pqc_ngcc_rng_bytes(&rs,cipher.salt,SALT_BYTES)||hash_h(h,pk)||hash_g(kt,h,(uint8_t*)m,cipher.salt)||
    mito_pke_encrypt(&cipher.c_pke,pk,m,kt+SHARED_SECRET_BYTES)) goto done;
 mito_c_kem_to_string(ct,&cipher);memcpy(ss,kt,zn);rc=0;
done:
 pqc_ngcc_rng_clear(&rs);pqc_secure_clear(m,sizeof(m));pqc_secure_clear(kt,sizeof(kt));return rc;
}
int pqc_mito_decaps_checked(uint8_t *ss,size_t zn,const uint8_t *ct,size_t cn,const uint8_t *sk,size_t sn) {
 if(!ss||!ct||!sk||zn!=PQC_MITO_SS_BYTES||cn!=PQC_MITO_CT_BYTES||sn!=PQC_MITO_SK_BYTES) return -1;
 ciphertext_kem_t cipher={0},check={0};uint64_t m[PARAM_K_BYTES/8]={0};
 uint8_t h[SEED_BYTES],kt[SHARED_SECRET_BYTES+SEED_BYTES],reject[SHARED_SECRET_BYTES],serialized[CIPHERTEXT_BYTES];
 int rc=-1;
 mito_c_kem_from_string(&cipher.c_pke,cipher.salt,ct);
 if(mito_pke_decrypt(m,sk+PUBLIC_KEY_BYTES,&cipher.c_pke)||hash_h(h,sk)||
    hash_g(kt,h,(uint8_t*)m,cipher.salt)||mito_pke_encrypt(&check.c_pke,sk,m,kt+SHARED_SECRET_BYTES)||
    hash_j(reject,h,sk+PUBLIC_KEY_BYTES+SEED_BYTES,&cipher)) goto done;
 memcpy(check.salt,cipher.salt,SALT_BYTES);mito_c_kem_to_string(serialized,&check);
 pqc_ct_select(kt,reject,SHARED_SECRET_BYTES,(uint8_t)(1^pqc_ct_equal(ct,serialized,CIPHERTEXT_BYTES)));
 memcpy(ss,kt,zn);rc=0;
done:
 pqc_secure_clear(m,sizeof(m));pqc_secure_clear(kt,sizeof(kt));pqc_secure_clear(reject,sizeof(reject));return rc;
}
static int keypair(uint8_t *pk,uint8_t *sk) { return pqc_mito_keypair_with_rng(pk,PQC_MITO_PK_BYTES,sk,PQC_MITO_SK_BYTES,NULL,NULL); }
static int encaps(uint8_t *ct,uint8_t *ss,const uint8_t *pk) { return pqc_mito_encaps_with_rng(ct,PQC_MITO_CT_BYTES,ss,PQC_MITO_SS_BYTES,pk,PQC_MITO_PK_BYTES,NULL,NULL); }
static int decaps(uint8_t *ss,const uint8_t *ct,const uint8_t *sk) { return pqc_mito_decaps_checked(ss,PQC_MITO_SS_BYTES,ct,PQC_MITO_CT_BYTES,sk,PQC_MITO_SK_BYTES); }
static const pqc_kem algorithm={"Mito-1-128",PQC_MITO_PK_BYTES,PQC_MITO_SK_BYTES,PQC_MITO_CT_BYTES,PQC_MITO_SS_BYTES,keypair,encaps,decaps};
const pqc_kem *pqc_ngcc_mito_algorithm(void) { return &algorithm; }
