#include "test_afs_kex_common.h"
#include "ngcc/bw128.h"
static int fail_step(afs_fixture *f,unsigned phase,const uint8_t *in,size_t n,size_t outcap)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();uint8_t out[1552],key[16],id[16];
    size_t on=9,kn=9,inlen=9;void *state=phase%2?f->b:f->a;
    memset(out,0xa5,sizeof(out));memset(key,0xa5,16);memset(id,0xa5,16);
    int rc=pqc_afs_step_with_rng(state,d->session_bytes,in,n,out,outcap,&on,key,16,&kn,id,16,&inlen,afs_bytes,&f->rng);
    return rc!=PQC_KEX_ERROR||on||kn||inlen||!afs_all(out,sizeof(out),0xa5)||
           !afs_all(key,16,0xa5)||!afs_all(id,16,0xa5)||!afs_all(state,d->session_bytes,0);
}
int main(void)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();uint8_t seed[64]={1};afs_fixture f;
    if(d->public_key_bytes!=784||d->secret_key_bytes!=1585||d->shared_secret_bytes!=16||d->pass_count!=4)return 1;
    unsigned cases=0;
    for(unsigned phase=0;phase<5;phase++)for(unsigned bad=0;bad<4;bad++){
        if(afs_setup(&f,seed))return 1;
        for(unsigned j=0;j<phase;j++)if(afs_flight(&f,j))return 1;
        const uint8_t *in=phase==0?NULL:phase==1?f.m1:phase==2?f.m2:phase==3?f.m3:f.m4;
        size_t n=phase?d->message_bytes[phase-1]:0,cap=phase<4?d->message_bytes[phase]:0;
        if(bad==0){if(n)n--;else in=f.m1;}
        if(bad==1)n++;
        if(bad==2){if(phase<4)cap--;else n=0;}
        if(bad==3){if(phase)in=NULL;else n=1;}
        if(fail_step(&f,phase,in,n,cap)){fprintf(stderr,"boundary %u %u\n",phase,bad);return 1;}
        afs_free(&f);cases++;
    }
    /* Mutating any identity byte must fail the supplied original-model CA. */
    for(unsigned phase=3;phase<=4;phase++)for(unsigned pos=0;pos<16;pos++){
        if(afs_setup(&f,seed))return 1;
        for(unsigned j=0;j<phase;j++)if(afs_flight(&f,j))return 1;
        uint8_t *in=phase==3?f.m3:f.m4;in[pos]^=1;
        if(fail_step(&f,phase,in,d->message_bytes[phase-1],1552))return 1;
        afs_free(&f);cases++;
    }
    /* Every flight has cryptographic fields authenticated by recovery of the
     * static public key, with explicit failure by the receiving final role. */
    for(unsigned corrupt=0;corrupt<4;corrupt++){
        if(afs_setup(&f,seed))return 1;
        int rejected=0;
        for(unsigned j=0;j<5;j++){
            if(afs_flight(&f,j)){rejected=1;break;}
            if(j==corrupt){uint8_t *m=j==0?f.m1:j==1?f.m2:j==2?f.m3:f.m4;
                size_t pos=j==0?10:j==1?800:j==2?100:20;m[pos]^=1;}
        }
        if(!rejected)return 1;
        afs_free(&f);cases++;
    }
    if(afs_setup(&f,seed))return 1;
    for(unsigned j=0;j<5;j++)if(afs_flight(&f,j))return 1;
    if(memcmp(f.ka,f.kb,16)||fail_step(&f,0,NULL,0,1552)||fail_step(&f,1,f.m1,784,1552))return 1;
    /* New sessions with identical long-term credentials draw fresh ephemerals. */
    uint8_t old_m1[784];memcpy(old_m1,f.m1,784);
    if(d->session_init(f.a,d->session_bytes,PQC_KEX_INITIATOR,f.ska,1585,f.ida,16,afs_ca,&f)||
       afs_flight(&f,0)||!memcmp(old_m1,f.m1,784))return 1;
    /* Invalid own credentials and noncanonical composite public keys reject. */
    f.ska[0]=0xff;f.ska[1]|=15;
    if(d->session_init(f.a,d->session_bytes,PQC_KEX_INITIATOR,f.ska,1585,f.ida,16,afs_ca,&f)==0||
       !afs_all(f.a,d->session_bytes,0))return 1;
    f.m1[0]=0xff;f.m1[1]|=15;
    if(d->session_init(f.b,d->session_bytes,PQC_KEX_RESPONDER,f.skb,1585,f.idb,16,afs_ca,&f)||
       fail_step(&f,1,f.m1,784,1552))return 1;
    afs_free(&f);
    /* Arbitrarily aligned caller storage and exact supplied clearing bounds. */
    if(afs_setup(&f,seed))return 1;
    uint8_t *misaligned=malloc(d->session_bytes+2);if(!misaligned)return 1;
    memset(misaligned,0xa5,d->session_bytes+2);
    if(d->session_init(misaligned+1,d->session_bytes,PQC_KEX_INITIATOR,f.ska,1585,f.ida,16,afs_ca,&f))return 1;
    d->session_clear(misaligned+1,d->session_bytes);
    if(misaligned[0]!=0xa5||misaligned[d->session_bytes+1]!=0xa5||!afs_all(misaligned+1,d->session_bytes,0))return 1;
    memset(misaligned,0xa5,d->session_bytes+2);d->session_clear(misaligned+1,3);
    if(!afs_all(misaligned+1,3,0)||misaligned[0]!=0xa5||misaligned[4]!=0xa5)return 1;
    free(misaligned);afs_free(&f);
    /* Public API really obtains fresh OS-seeded local streams. */
    if(afs_setup(&f,seed)||d->keypair(f.pka,784,f.ska,1585)||d->keypair(f.pkb,784,f.skb,1585)||
       d->session_init(f.a,d->session_bytes,PQC_KEX_INITIATOR,f.ska,1585,f.ida,16,afs_ca,&f)||
       d->session_init(f.b,d->session_bytes,PQC_KEX_RESPONDER,f.skb,1585,f.idb,16,afs_ca,&f))return 1;
    for(unsigned j=0;j<5;j++){
        const uint8_t *in=j==0?NULL:j==1?f.m1:j==2?f.m2:j==3?f.m3:f.m4;
        uint8_t *out=j==0?f.m1:j==1?f.m2:j==2?f.m3:j==3?f.m4:NULL;
        size_t n=j?d->message_bytes[j-1]:0,want=j<4?d->message_bytes[j]:0,on=0,kn=0,idn=0;
        int rc=d->step(j%2?f.b:f.a,d->session_bytes,in,n,out,want,&on,j%2?f.kb:f.ka,16,&kn,f.peer,16,&idn);
        if(rc!=(j<3?PQC_KEX_MORE:PQC_KEX_DONE)||on!=want||kn!=(j<3?0u:16u)||idn!=kn)return 1;
    }
    if(memcmp(f.ka,f.kb,16))return 1;
    afs_free(&f);
    printf("AFS-C128: %u length/identity/tamper cases, fresh ephemeral, canonical keys, lifecycle and capacities passed\n",cases);
    return 0;
}
