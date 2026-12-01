#include "../../alg/ngcc_nev_ake/internal.h"
#include "../../alg/ngcc_nev_ake/reference/math.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr,"NEV contract line %d\n",__LINE__); return 1; } } while (0)
static int same(const uint8_t *p, size_t n, uint8_t value)
{ for (size_t i=0;i<n;++i) if (p[i]!=value) return 0; return 1; }
static int rng(void *ctx, uint8_t *out, size_t n)
{ return get_random_number(ctx,out,(unsigned long long)n*8); }
static int begin(const pqc_kex *k, void *a, void *b, const uint8_t *ska,
                  const uint8_t *skb, const uint8_t *pka, const uint8_t *pkb,
                  const uint8_t *ida, const uint8_t *idb)
{
    return k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,16,idb,16) ||
           k->session_init(b,k->session_bytes,PQC_KEX_RESPONDER,skb,1360,pka,672,ida,16,idb,16);
}
int main(void)
{
    const pqc_kex *k=pqc_ngcc_nev_ake_algorithm();
    CHECK(k->public_key_bytes==672 && k->secret_key_bytes==1360 && k->shared_secret_bytes==16 &&
          k->identity_bytes==16 && k->pass_count==2 && k->message_bytes[0]==1344 && k->message_bytes[1]==1344);
    uint8_t pka[672],pkb[672],ska[1360],skb[1360],m1[1345],m2[1345],ka[17],kb[17];
    uint8_t ida[16]={1},idb[16]={2},ide[16]={3},seed[32]={4};
    DRNG_ctx random;
    CHECK(!init_random_number(&random,seed,sizeof(seed)));
    CHECK(!pqc_nev_keypair_with_rng(pka,672,ska,1360,rng,&random));
    CHECK(!pqc_nev_keypair_with_rng(pkb,672,skb,1360,rng,&random));
    /* Deliberately unaligned byte state. Trailing capacity is never touched. */
    uint8_t *storage_a=malloc(k->session_bytes+2),*storage_b=malloc(k->session_bytes+2);
    CHECK(storage_a && storage_b);
    uint8_t *a=storage_a+1,*b=storage_b+1;
    memset(storage_a,0xa5,k->session_bytes+2); memset(storage_b,0xa5,k->session_bytes+2);
    size_t written=77,keylen=77;
    CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
    CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
    CHECK(written==1344 && keylen==0);
    CHECK(k->step(b,k->session_bytes,m1,1344,m2,1344,&written,kb,16,&keylen)==PQC_KEX_DONE);
    CHECK(written==1344 && keylen==16 && same(b,k->session_bytes,0));
    CHECK(k->step(a,k->session_bytes,m2,1344,NULL,0,&written,ka,16,&keylen)==PQC_KEX_DONE);
    CHECK(written==0 && keylen==16 && !memcmp(ka,kb,16) && same(a,k->session_bytes,0));
    CHECK(storage_a[0]==0xa5 && a[k->session_bytes]==0xa5 && storage_b[0]==0xa5 && b[k->session_bytes]==0xa5);
    memset(ka,0xa5,17);
    CHECK(k->step(a,k->session_bytes,m2,1344,NULL,0,&written,ka,16,&keylen)==PQC_KEX_ERROR);
    CHECK(!written && !keylen && same(ka,17,0xa5));

    /* A copied credential under Eve's distinct identity cannot misbind Alice. */
    CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
    CHECK(!k->session_init(b,k->session_bytes,PQC_KEX_RESPONDER,skb,1360,pka,672,ide,16,idb,16));
    CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
    CHECK(k->step(b,k->session_bytes,m1,1344,m2,1344,&written,kb,16,&keylen)==PQC_KEX_DONE);
    CHECK(k->step(a,k->session_bytes,m2,1344,NULL,0,&written,ka,16,&keylen)==PQC_KEX_DONE);
    CHECK(memcmp(ka,kb,16)!=0);

    /* Exactly sized modified PKE ciphertexts follow implicit rejection. */
    for (unsigned which=0;which<2;++which) {
        CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
        CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
        if (!which) m1[0]^=1;
        CHECK(k->step(b,k->session_bytes,m1,1344,m2,1344,&written,kb,16,&keylen)==PQC_KEX_DONE);
        if (which) m2[0]^=1;
        CHECK(k->step(a,k->session_bytes,m2,1344,NULL,0,&written,ka,16,&keylen)==PQC_KEX_DONE);
        CHECK(memcmp(ka,kb,16)!=0);
    }
    const size_t badlen[]={0,1,671,672,1343,1345,SIZE_MAX};
    for (unsigned i=0;i<sizeof(badlen)/sizeof(badlen[0]);++i) {
        CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
        memset(m2,0xa5,sizeof(m2)); memset(kb,0xa5,sizeof(kb));
        CHECK(k->step(b,k->session_bytes,m1,badlen[i],m2,1344,&written,kb,16,&keylen)==PQC_KEX_ERROR);
        CHECK(!written && !keylen && same(b,k->session_bytes,0) && same(m2,sizeof(m2),0xa5) && same(kb,sizeof(kb),0xa5));
        CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
        CHECK(k->step(a,k->session_bytes,m2,badlen[i],NULL,0,&written,ka,16,&keylen)==PQC_KEX_ERROR);
        CHECK(same(a,k->session_bytes,0));
    }
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,16,ida,16)==-1);
    CHECK(k->session_init(a,k->session_bytes,(pqc_kex_role)9,ska,1360,pkb,672,ida,16,idb,16)==-1);
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1359,pkb,672,ida,16,idb,16)==-1);
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,671,ida,16,idb,16)==-1);
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,NULL,16,idb,16)==-1);
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,15,idb,16)==-1);
    memset(a,0xa5,k->session_bytes+1);
    CHECK(k->session_init(a,k->session_bytes-1,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,16,idb,16)==-1);
    CHECK(same(a,k->session_bytes-1,0) && a[k->session_bytes-1]==0xa5 && a[k->session_bytes]==0xa5);
    CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
    memset(m1,0xa5,sizeof(m1));
    CHECK(k->step(a,k->session_bytes,NULL,0,m1,1343,&written,NULL,0,&keylen)==-1 && same(m1,sizeof(m1),0xa5));
    CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
    CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
    CHECK(k->step(b,k->session_bytes,m1,1344,m2,1344,&written,kb,15,&keylen)==-1);
    CHECK(same(b,k->session_bytes,0));

    /* Encode an equivalent public key with an out-of-range base-q digit. */
    poly alias;
    pqc_nev_poly_frombytes(&alias,pkb);
    unsigned found=0;
    for (unsigned i=0;i<512;i+=2) {
        if ((uint32_t)(alias.coeffs[i+1]+1409)*1409u+(uint16_t)alias.coeffs[i] < (1u<<21)) {
            alias.coeffs[i+1]+=1409; found=1; break;
        }
    }
    CHECK(found);
    uint8_t badpk[672]; pqc_nev_poly_tobytes(badpk,&alias);
    CHECK(!pqc_nev_poly_canonical(badpk));
    CHECK(k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,badpk,672,ida,16,idb,16)==-1);
    CHECK(!begin(k,a,b,ska,skb,pka,pkb,ida,idb));
    CHECK(k->step(a,k->session_bytes,NULL,0,m1,1344,&written,NULL,0,&keylen)==PQC_KEX_MORE);
    memcpy(m1+672,badpk,672);
    CHECK(k->step(b,k->session_bytes,m1,1344,m2,1344,&written,kb,16,&keylen)==-1);
    k->session_clear(a,k->session_bytes); k->session_clear(b,k->session_bytes);
    CHECK(same(a,k->session_bytes,0) && same(b,k->session_bytes,0));
    free(storage_a);free(storage_b);
    puts("NEV-AKE contracts: identities, canonical credentials, lengths, implicit rejection, one-shot state and erasure PASS");
    return 0;
}
