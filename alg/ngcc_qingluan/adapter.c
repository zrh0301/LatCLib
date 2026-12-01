/* QingLuan-128, pinned NGCC sign-20 reference transcript. The 384/512
 * variants are not enabled. The protocol's hash/XOF domains remain unchanged.
 * See external source manifest for provenance; no permissive license inferred. */
#include "internal.h"
#include "reference/api.h"
#include "reference/operation.h"
#include "core/pqc_signature.h"
#include "util/secure_clear.h"
#include <limits.h>
#include <string.h>
#define MSG_MAX (ULLONG_MAX/8-128)
int pqc_ngcc_qingluan_keypair_rng(uint8_t *pk,size_t plen,uint8_t *sk,size_t slen,pqc_rng_func rng,void *ctx)
{
    ql_operation op={0};int rc=-1;
    if(!pk || !sk || plen!=QINGLUAN_PK_BYTES || slen!=QINGLUAN_SK_BYTES)return -1;
    if(pqc_ngcc_rng_init(&op.rng,rng,ctx)==0)rc=crypto_sign_keypair(pk,sk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));
    if(rc){pqc_secure_clear(pk,plen);pqc_secure_clear(sk,slen);}
    return rc? -1:0;
}
int pqc_ngcc_qingluan_signature_rng(uint8_t *sig,size_t cap,size_t *slen,const uint8_t *m,size_t n,const uint8_t *sk,size_t sklen,pqc_rng_func rng,void *ctx)
{
    ql_operation op={0};int rc=-1;
    if(!sig || !slen || !sk || (!m && n) || n>MSG_MAX || cap<QINGLUAN_SIG_BYTES || sklen!=QINGLUAN_SK_BYTES)return -1;
    *slen=0;
    if(pqc_ngcc_rng_init(&op.rng,rng,ctx)==0)rc=crypto_sign_signature(sig,slen,m,n,sk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));
    if(rc){pqc_secure_clear(sig,QINGLUAN_SIG_BYTES);*slen=0;}
    return rc? -1:0;
}
int pqc_ngcc_qingluan_verify(const uint8_t *sig,size_t slen,const uint8_t *m,size_t n,const uint8_t *pk,size_t plen)
{
    ql_operation op={0};
    if(!sig || !pk || (!m && n) || n>MSG_MAX || slen!=QINGLUAN_SIG_BYTES || plen!=QINGLUAN_PK_BYTES)return -1;
    int rc=crypto_sign_verify(sig,slen,m,n,pk,&op);
    if(op.failed)rc=-1;
    pqc_secure_clear(&op,sizeof(op));return rc? -1:0;
}
static int keypair(uint8_t *pk,uint8_t *sk){return pqc_ngcc_qingluan_keypair_rng(pk,QINGLUAN_PK_BYTES,sk,QINGLUAN_SK_BYTES,NULL,NULL);}
static int sign_message(uint8_t *sm,size_t *smlen,const uint8_t *m,size_t n,const uint8_t *sk)
{
    size_t siglen=0;
    if(!sm || !smlen || n>SIZE_MAX-QINGLUAN_SIG_BYTES)return -1;
    int rc=pqc_ngcc_qingluan_signature_rng(sm,QINGLUAN_SIG_BYTES,&siglen,m,n,sk,QINGLUAN_SK_BYTES,NULL,NULL);
    if(rc){*smlen=0;return -1;}
    if(n)memcpy(sm+siglen,m,n);
    *smlen=siglen+n;return 0;
}
static int open_message(uint8_t *m,size_t *n,const uint8_t *sm,size_t slen,const uint8_t *pk)
{
    if(!m || !n || !sm || slen<QINGLUAN_SIG_BYTES)return -1;
    size_t len=slen-QINGLUAN_SIG_BYTES;
    if(pqc_ngcc_qingluan_verify(sm,QINGLUAN_SIG_BYTES,sm+QINGLUAN_SIG_BYTES,len,pk,QINGLUAN_PK_BYTES)){*n=0;return -1;}
    if(len)memcpy(m,sm+QINGLUAN_SIG_BYTES,len);
    *n=len;return 0;
}
const pqc_signature *pqc_ngcc_qingluan_algorithm(void)
{
    static const pqc_signature descriptor={"QingLuan-128",QINGLUAN_PK_BYTES,QINGLUAN_SK_BYTES,QINGLUAN_SIG_BYTES,keypair,sign_message,open_message};return &descriptor;
}
