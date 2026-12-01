/* COMPASS-SIG-128, pinned NGCC sign-06 reference transcript. Other
 * variants are not enabled. Submitted rounding and hash domains are preserved.
 * See external source manifest for provenance; no permissive license inferred. */
#include "internal.h"
#include "reference/sign.h"
#include "reference/operation.h"
#include "core/pqc_signature.h"
#include "util/secure_clear.h"
#include <limits.h>
#include <string.h>
_Static_assert(COMPASS_SIG_PK_BYTES==CRYPTO_PUBLICKEYBYTES,"public key size");
_Static_assert(COMPASS_SIG_SK_BYTES==CRYPTO_SECRETKEYBYTES,"secret key size");
_Static_assert(COMPASS_SIG_SIG_BYTES==CRYPTO_BYTES,"signature size");
#define MSG_MAX (ULLONG_MAX/8-128)
int pqc_ngcc_compass_sig_keypair_rng(uint8_t *pk,size_t plen,uint8_t *sk,size_t slen,pqc_rng_func rng,void *ctx)
{
    cs_operation op={0};int rc=-1;
    if(!pk || !sk || plen!=COMPASS_SIG_PK_BYTES || slen!=COMPASS_SIG_SK_BYTES)return -1;
    if(pqc_ngcc_rng_init(&op.rng,rng,ctx)==0)rc=crypto_sign_keypair(pk,sk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));
    if(rc){pqc_secure_clear(pk,plen);pqc_secure_clear(sk,slen);}
    return rc? -1:0;
}
int pqc_ngcc_compass_sig_signature_rng(uint8_t *sig,size_t cap,size_t *slen,const uint8_t *m,size_t n,const uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    cs_operation op={0};int rc=-1;
    if(!sig || !slen || !sk || (!m && n) || n>MSG_MAX || cap<COMPASS_SIG_SIG_BYTES || sklen!=COMPASS_SIG_SK_BYTES)return -1;
    *slen=0;
    (void)rng; (void)ctx; /* Submitted signing is deterministic. */
    rc=crypto_sign_signature(sig,slen,m,n,NULL,0,sk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));
    if(rc){pqc_secure_clear(sig,COMPASS_SIG_SIG_BYTES);*slen=0;}
    return rc? -1:0;
}
int pqc_ngcc_compass_sig_verify(const uint8_t *sig,size_t slen,const uint8_t *m,size_t n,const uint8_t *pk,size_t plen)
{
    cs_operation op={0};
    if(!sig || !pk || (!m && n) || n>MSG_MAX || slen!=COMPASS_SIG_SIG_BYTES || plen!=COMPASS_SIG_PK_BYTES)return -1;
    int rc=crypto_sign_verify(sig,slen,m,n,NULL,0,pk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));return rc? -1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_ngcc_compass_sig_keypair_rng(pk,COMPASS_SIG_PK_BYTES,sk,COMPASS_SIG_SK_BYTES,NULL,NULL);}
static int sign_message(uint8_t *sm,size_t *smlen,const uint8_t *m,size_t n,const uint8_t *sk)
{
    size_t siglen=0;
    if(!sm || !smlen || n>SIZE_MAX-COMPASS_SIG_SIG_BYTES)return -1;
    int rc=pqc_ngcc_compass_sig_signature_rng(sm,COMPASS_SIG_SIG_BYTES,&siglen,m,n,sk,COMPASS_SIG_SK_BYTES,NULL,NULL);
    if(rc){*smlen=0;return -1;}
    if(n)memcpy(sm+siglen,m,n);
    *smlen=siglen+n;return 0;
}
static int open_message(uint8_t *m,size_t *n,const uint8_t *sm,size_t slen,const uint8_t *pk)
{
    if(!m || !n || !sm || slen<COMPASS_SIG_SIG_BYTES)return -1;
    size_t len=slen-COMPASS_SIG_SIG_BYTES;
    if(pqc_ngcc_compass_sig_verify(sm,COMPASS_SIG_SIG_BYTES,sm+COMPASS_SIG_SIG_BYTES,len,pk,COMPASS_SIG_PK_BYTES)){*n=0;return -1;}
    if(len)memcpy(m,sm+COMPASS_SIG_SIG_BYTES,len);
    *n=len;return 0;
}
const pqc_signature *pqc_ngcc_compass_sig_algorithm(void)
{
    static const pqc_signature descriptor={"COMPASS-SIG-128",COMPASS_SIG_PK_BYTES,COMPASS_SIG_SK_BYTES,COMPASS_SIG_SIG_BYTES,keypair,sign_message,open_message};return &descriptor;
}
