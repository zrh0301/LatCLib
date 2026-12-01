#ifndef PQC_TEST_AFS_COMMON_H
#define PQC_TEST_AFS_COMMON_H
#include "../../alg/ngcc_afs_kex/internal.h"
#include "util/ct.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
typedef struct {
    uint8_t pka[784],ska[1585],pkb[784],skb[1585],ida[16],idb[16];
    uint8_t m1[784],m2[1552],m3[800],m4[32],ka[16],kb[16],peer[16];
    DRNG_ctx rng;void *a,*b;unsigned ca_calls;int ca_reject;
} afs_fixture;
static int afs_bytes(void *ctx,uint8_t *out,size_t n)
{return get_random_number(ctx,out,(unsigned long long)n*8);}
static int afs_ca(void *ctx,const uint8_t *id,size_t ni,const uint8_t *pk,size_t nk)
{
    afs_fixture *f=ctx;f->ca_calls++;
    if(f->ca_reject||ni!=16||nk!=784)return 0;
    return (pqc_ct_equal(id,f->ida,16)&&pqc_ct_equal(pk,f->pka,784))||
           (pqc_ct_equal(id,f->idb,16)&&pqc_ct_equal(pk,f->pkb,784));
}
static int afs_all(const uint8_t *p,size_t n,uint8_t v)
{for(size_t i=0;i<n;i++)if(p[i]!=v)return 0;return 1;}
static int afs_setup(afs_fixture *f,const uint8_t seed[64])
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();memset(f,0,sizeof(*f));
    if(init_random_number(&f->rng,seed,64))return -1;
    memset(f->ida,0x41,16);memset(f->idb,0x42,16);
    if(pqc_afs_keypair_with_rng(f->pka,784,f->ska,1585,afs_bytes,&f->rng)||
       pqc_afs_keypair_with_rng(f->pkb,784,f->skb,1585,afs_bytes,&f->rng))return -1;
    f->a=malloc(d->session_bytes);f->b=malloc(d->session_bytes);
    if(!f->a||!f->b)return -1;
    return d->session_init(f->a,d->session_bytes,PQC_KEX_INITIATOR,f->ska,1585,f->ida,16,afs_ca,f)||
           d->session_init(f->b,d->session_bytes,PQC_KEX_RESPONDER,f->skb,1585,f->idb,16,afs_ca,f);
}
static void afs_free(afs_fixture *f)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();
    d->session_clear(f->a,d->session_bytes);d->session_clear(f->b,d->session_bytes);
    free(f->a);free(f->b);f->a=NULL;f->b=NULL;
}
static int afs_flight(afs_fixture *f,unsigned flight)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();
    const uint8_t *in=flight==0?NULL:flight==1?f->m1:flight==2?f->m2:flight==3?f->m3:f->m4;
    size_t ilen=flight==0?0:d->message_bytes[flight-1],olen=777,klen=777,idlen=777;
    uint8_t *out=flight==0?f->m1:flight==1?f->m2:flight==2?f->m3:flight==3?f->m4:NULL;
    void *s=(flight%2)?f->b:f->a;uint8_t *key=(flight%2)?f->kb:f->ka;
    size_t want=flight<4?d->message_bytes[flight]:0;
    int rc=pqc_afs_step_with_rng(s,d->session_bytes,in,ilen,out,want,&olen,key,16,&klen,
                                f->peer,16,&idlen,afs_bytes,&f->rng);
    if(rc!=(flight>=3?PQC_KEX_DONE:PQC_KEX_MORE)||olen!=want||
       klen!=(flight>=3?16u:0u)||idlen!=klen)return -1;
    if(flight>=3&&memcmp(f->peer,flight==3?f->ida:f->idb,16))return -1;
    return 0;
}
#endif
