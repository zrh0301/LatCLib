/* AFS-KEX-C128 normative pMAKE-BW, Fig18 pp59-60. Four genuine messages,
 * fresh per-session composite keys, and post-specified peer certification.
 * Wire/static-key formats intentionally differ from the defective submitted
 * uniform wrapper, which stores ephemeral keys in long-term credentials.
 */
#include "internal.h"
#include "ngcc/bw128.h"
#include "ngcc/auxfunc.h"
#include "util/secure_clear.h"
#include <string.h>

typedef struct {
    uint32_t magic;
    uint8_t role,stage,reserved[2];
    pqc_kex_verify_identity verify;
    void *verify_ctx;
    uint8_t own_id[16],own_sk[1585],peer_cpk[784],seed[16],keys[48];
} afs_session;
#define AFS_MAGIC UINT32_C(0x41465331)

static void clear(void *state,size_t capacity)
{if(state)pqc_secure_clear(state,capacity<sizeof(afs_session)?capacity:sizeof(afs_session));}
static int init(void *state,size_t capacity,pqc_kex_role role,
                 const uint8_t *sk,size_t skbytes,const uint8_t *id,size_t idbytes,
                 pqc_kex_verify_identity verify,void *ctx)
{
    afs_session s;int rc=-1;memset(&s,0,sizeof(s));clear(state,capacity);
    if(!state||capacity<sizeof(s)||!sk||skbytes!=1585||!id||idbytes!=16||!verify||
       (role!=PQC_KEX_INITIATOR&&role!=PQC_KEX_RESPONDER)||!pqc_bw128_secret_canonical(sk))goto done;
    s.magic=AFS_MAGIC;s.role=(uint8_t)role;s.verify=verify;s.verify_ctx=ctx;
    memcpy(s.own_sk,sk,1585);memcpy(s.own_id,id,16);memcpy(state,&s,sizeof(s));rc=0;
done:pqc_secure_clear(&s,sizeof(s));return rc;
}
int pqc_afs_keypair_with_rng(uint8_t *pk,size_t pkcap,uint8_t *sk,size_t skcap,
                            pqc_rng_func callback,void *ctx)
{
    uint8_t p[784],s[1585],coins[32];pqc_ngcc_rng rng;int rc=-1;memset(&rng,0,sizeof(rng));
    if(!pk||pkcap<784||!sk||skcap<1585)goto done;
    if(pqc_ngcc_rng_init(&rng,callback,ctx)||pqc_ngcc_rng_bytes(&rng,coins,32)||
       pqc_bwkem_keypair_derand(p,s,coins))goto done;
    memcpy(pk,p,784);memcpy(sk,s,1585);rc=0;
done:pqc_ngcc_rng_clear(&rng);pqc_secure_clear(coins,sizeof(coins));
    pqc_secure_clear(p,sizeof(p));pqc_secure_clear(s,sizeof(s));return rc;
}
static int derive(uint8_t out[48],const uint8_t ka[16],const uint8_t kb[16])
{
    uint8_t input[32];memcpy(input,ka,16);memcpy(input+16,kb,16);
    int rc=pseudoXOF(384,input,256,out);pqc_secure_clear(input,sizeof(input));return rc? -1:0;
}
int pqc_afs_step_with_rng(void *state,size_t capacity,const uint8_t *input,size_t input_bytes,
                          uint8_t *output,size_t outcap,size_t *outbytes,
                          uint8_t *key,size_t keycap,size_t *keybytes,
                          uint8_t *peer_id,size_t idcap,size_t *idbytes,
                          pqc_rng_func callback,void *ctx)
{
    afs_session s;pqc_ngcc_rng rng;
    uint8_t msg[1552],pk[784],csk[1585],coins[16],ka[16],kb[16],seed[16];
    size_t produced=0;int rc=PQC_KEX_ERROR;
    memset(&s,0,sizeof(s));memset(&rng,0,sizeof(rng));
    if(outbytes)*outbytes=0;
    if(keybytes)*keybytes=0;
    if(idbytes)*idbytes=0;
    if(!state||capacity<sizeof(s)||!outbytes||!keybytes||!idbytes)goto done;
    memcpy(&s,state,sizeof(s));
    if(s.magic!=AFS_MAGIC||s.role>1||s.reserved[0]||s.reserved[1]||!s.verify)goto done;
    if(s.role==PQC_KEX_INITIATOR&&s.stage==0){
        if(input||input_bytes||!output||outcap<784)goto done;
        if(pqc_ngcc_rng_init(&rng,callback,ctx)||pqc_ngcc_rng_bytes(&rng,s.seed,16)||
           pqc_bw128_composite(msg,csk,s.own_sk,s.seed))goto done;
        memcpy(s.own_sk,csk,1585);s.stage=1;produced=784;rc=PQC_KEX_MORE;
    }else if(s.role==PQC_KEX_RESPONDER&&s.stage==0){
        if(!input||input_bytes!=784||!output||outcap<1552||!pqc_bw128_public_canonical(input))goto done;
        if(pqc_ngcc_rng_init(&rng,callback,ctx)||pqc_ngcc_rng_bytes(&rng,s.seed,16)||
           pqc_bw128_composite(msg,csk,s.own_sk,s.seed)||pqc_ngcc_rng_bytes(&rng,coins,16)||
           pqc_bwkem_enc_derand(msg+784,s.keys,input,coins))goto done;
        memcpy(s.own_sk,csk,1585);memcpy(s.peer_cpk,input,784);s.stage=1;produced=1552;rc=PQC_KEX_MORE;
    }else if(s.role==PQC_KEX_INITIATOR&&s.stage==1){
        if(!input||input_bytes!=1552||!output||outcap<800||!pqc_bw128_public_canonical(input))goto done;
        if(pqc_bwkem_dec(ka,input+784,s.own_sk)||pqc_ngcc_rng_init(&rng,callback,ctx)||
           pqc_ngcc_rng_bytes(&rng,coins,16)||pqc_bwkem_enc_derand(msg+16,kb,input,coins)||
           derive(s.keys,ka,kb))goto done;
        memcpy(msg,s.own_id,16);
        for(unsigned i=0;i<16;i++)msg[784+i]=s.seed[i]^s.keys[16+i];
        memcpy(s.peer_cpk,input,784);pqc_secure_clear(s.own_sk,sizeof(s.own_sk));
        pqc_secure_clear(s.seed,sizeof(s.seed));s.stage=2;produced=800;rc=PQC_KEX_MORE;
    }else if(s.role==PQC_KEX_RESPONDER&&s.stage==1){
        if(!input||input_bytes!=800||!output||outcap<32||!key||keycap<16||!peer_id||idcap<16)goto done;
        if(pqc_bwkem_dec(kb,input+16,s.own_sk)||derive(s.keys,s.keys,kb))goto done;
        for(unsigned i=0;i<16;i++)seed[i]=input[784+i]^s.keys[16+i];
        if(pqc_bw128_extract(pk,s.peer_cpk,seed)||s.verify(s.verify_ctx,input,16,pk,784)!=1)goto done;
        memcpy(msg,s.own_id,16);for(unsigned i=0;i<16;i++)msg[16+i]=s.seed[i]^s.keys[32+i];
        produced=32;rc=PQC_KEX_DONE;
    }else if(s.role==PQC_KEX_INITIATOR&&s.stage==2){
        if(!input||input_bytes!=32||!key||keycap<16||!peer_id||idcap<16)goto done;
        for(unsigned i=0;i<16;i++)seed[i]=input[16+i]^s.keys[32+i];
        if(pqc_bw128_extract(pk,s.peer_cpk,seed)||s.verify(s.verify_ctx,input,16,pk,784)!=1)goto done;
        rc=PQC_KEX_DONE;
    }
    if(rc>=0){
        if(produced)memcpy(output,msg,produced);
        *outbytes=produced;
        if(rc==PQC_KEX_DONE){memcpy(key,s.keys,16);memcpy(peer_id,input,16);*keybytes=16;*idbytes=16;}
    }
done:
    if(rc==PQC_KEX_MORE)memcpy(state,&s,sizeof(s));else clear(state,capacity);
    pqc_secure_clear(&s,sizeof(s));pqc_ngcc_rng_clear(&rng);pqc_secure_clear(msg,sizeof(msg));
    pqc_secure_clear(pk,sizeof(pk));pqc_secure_clear(csk,sizeof(csk));pqc_secure_clear(coins,sizeof(coins));
    pqc_secure_clear(ka,sizeof(ka));pqc_secure_clear(kb,sizeof(kb));pqc_secure_clear(seed,sizeof(seed));return rc;
}
static int keypair(uint8_t *pk,size_t pc,uint8_t *sk,size_t sc)
{return pqc_afs_keypair_with_rng(pk,pc,sk,sc,NULL,NULL);}
static int step(void *s,size_t cap,const uint8_t *in,size_t n,uint8_t *out,size_t oc,size_t *on,
                 uint8_t *key,size_t kc,size_t *kn,uint8_t *id,size_t ic,size_t *inbytes)
{return pqc_afs_step_with_rng(s,cap,in,n,out,oc,on,key,kc,kn,id,ic,inbytes,NULL,NULL);}
const pqc_post_kex *pqc_ngcc_afs_kex_algorithm(void)
{
    static const pqc_post_kex descriptor={"AFS-KEX-C128-pMAKE",784,1585,16,16,sizeof(afs_session),4,
                                          {784,1552,800,32},keypair,init,step,clear};
    return &descriptor;
}
