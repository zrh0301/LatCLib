#include "core/pqc_kex.h"
#include "core/pqc_kem.h"
#include "core/pqc_signature.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int signature_roundtrip(const pqc_signature *s)
{
    const uint8_t msg[] = {1, 2, 3, 4};
    uint8_t *pk = malloc(s->public_key_bytes);
    uint8_t *sk = malloc(s->secret_key_bytes);
    uint8_t *sm = malloc(s->signature_bytes + sizeof(msg));
    uint8_t *out = malloc(s->signature_bytes + sizeof(msg));
    size_t slen = 0, mlen = 0;
    int failed = !pk || !sk || !sm || !out ||
                 s->keypair(pk, sk) != 0 ||
                 s->sign(sm, &slen, msg, sizeof(msg), sk) != 0 ||
                 s->open(out, &mlen, sm, slen, pk) != 0 ||
                 mlen != sizeof(msg) || memcmp(out, msg, sizeof(msg)) != 0;
    free(out);
    free(sm);
    free(sk);
    free(pk);
    if (failed)
        fprintf(stderr, "Coexistence: %s signature round trip failed\n", s->name);
    return failed;
}

static int kem_roundtrip(const pqc_kem *k)
{
    uint8_t *pk = malloc(k->public_key_bytes);
    uint8_t *sk = malloc(k->secret_key_bytes);
    uint8_t *ct = malloc(k->ciphertext_bytes);
    uint8_t *ss = malloc(k->shared_secret_bytes);
    uint8_t *out = malloc(k->shared_secret_bytes);
    int failed = !pk || !sk || !ct || !ss || !out ||
                 k->keypair(pk, sk) != 0 ||
                 k->encaps(ct, ss, pk) != 0 ||
                 k->decaps(out, ct, sk) != 0 ||
                 memcmp(out, ss, k->shared_secret_bytes) != 0;
    free(out);
    free(ss);
    free(ct);
    free(sk);
    free(pk);
    if (failed)
        fprintf(stderr, "Coexistence: %s KEM round trip failed\n", k->name);
    return failed;
}

#if defined(PQC_NGCC_LINK_TEST_NEV_AKE) || defined(PQC_NGCC_LINK_TEST_TRIQ_KEX) || defined(PQC_NGCC_LINK_TEST_CRETAKE)
static int kex_roundtrip(const pqc_kex *k, int fixed_role_labels)
{
    uint8_t *pka=malloc(k->public_key_bytes),*pkb=malloc(k->public_key_bytes);
    uint8_t *ska=malloc(k->secret_key_bytes),*skb=malloc(k->secret_key_bytes);
    uint8_t *a=malloc(k->session_bytes),*b=malloc(k->session_bytes);
    uint8_t *ida=k->identity_bytes?calloc(k->identity_bytes,1):NULL,*idb=k->identity_bytes?calloc(k->identity_bytes,1):NULL;
    uint8_t *m1=malloc(k->message_bytes[0]),*m2=malloc(k->message_bytes[1]);
    uint8_t *ka=malloc(k->shared_secret_bytes),*kb=malloc(k->shared_secret_bytes);
    size_t n=0,s=0;
    int failed=1;
    if(!pka||!pkb||!ska||!skb||!a||!b||(k->identity_bytes&&(!ida||!idb))||!m1||!m2||!ka||!kb)goto done;
    if(fixed_role_labels) {
        if(k->identity_bytes!=4)goto done;
        memcpy(ida,"ID_A",4);memcpy(idb,"ID_B",4);
    } else if(k->identity_bytes){ida[0]=1;idb[0]=2;}
    if(k->keypair(pka,k->public_key_bytes,ska,k->secret_key_bytes)||
       k->keypair(pkb,k->public_key_bytes,skb,k->secret_key_bytes)||
       k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,k->secret_key_bytes,pkb,k->public_key_bytes,ida,k->identity_bytes,idb,k->identity_bytes)||
       k->session_init(b,k->session_bytes,PQC_KEX_RESPONDER,skb,k->secret_key_bytes,pka,k->public_key_bytes,ida,k->identity_bytes,idb,k->identity_bytes)||
       k->step(a,k->session_bytes,NULL,0,m1,k->message_bytes[0],&n,NULL,0,&s)!=PQC_KEX_MORE||n!=k->message_bytes[0]||s||
       k->step(b,k->session_bytes,m1,n,m2,k->message_bytes[1],&n,kb,k->shared_secret_bytes,&s)!=PQC_KEX_DONE||n!=k->message_bytes[1]||s!=k->shared_secret_bytes||
       k->step(a,k->session_bytes,m2,n,NULL,0,&n,ka,k->shared_secret_bytes,&s)!=PQC_KEX_DONE||n||s!=k->shared_secret_bytes||
       memcmp(ka,kb,k->shared_secret_bytes))goto done;
    failed=0;
done:
    k->session_clear(a,k->session_bytes);k->session_clear(b,k->session_bytes);
    free(pka);free(pkb);free(ska);free(skb);free(a);free(b);free(ida);free(idb);
    free(m1);free(m2);free(ka);free(kb);
    return failed;
}

#endif

#ifdef PQC_NGCC_LINK_TEST_AFS_KEX
/* Public-header-only AFS-C128 smoke test for installation/coexistence. */
#include "core/pqc_post_kex.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint8_t pka[784],pkb[784],ida[16],idb[16];} afs_ca_table;
static int afs_certified(void *ctx,const uint8_t *id,size_t ni,const uint8_t *pk,size_t np)
{
    const afs_ca_table *ca=ctx;
    if(ni!=16||np!=784)return 0;
    return (!memcmp(id,ca->ida,16)&&!memcmp(pk,ca->pka,784))||
           (!memcmp(id,ca->idb,16)&&!memcmp(pk,ca->pkb,784));
}
static int test_afs_kex(void)
{
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();afs_ca_table ca;
    uint8_t ska[1585],skb[1585],m1[784],m2[1552],m3[800],m4[32],ka[16],kb[16],peer[16];
    int result=1;void *a=malloc(d->session_bytes),*b=malloc(d->session_bytes);
    if(!a||!b)goto done;
    memset(ca.ida,0x41,16);memset(ca.idb,0x42,16);
    if(d->keypair(ca.pka,784,ska,1585)||d->keypair(ca.pkb,784,skb,1585)||
       d->session_init(a,d->session_bytes,PQC_KEX_INITIATOR,ska,1585,ca.ida,16,afs_certified,&ca)||
       d->session_init(b,d->session_bytes,PQC_KEX_RESPONDER,skb,1585,ca.idb,16,afs_certified,&ca))goto done;
    for(unsigned phase=0;phase<5;phase++){
        const uint8_t *in=phase==0?NULL:phase==1?m1:phase==2?m2:phase==3?m3:m4;
        uint8_t *out=phase==0?m1:phase==1?m2:phase==2?m3:phase==3?m4:NULL;
        size_t n=phase?d->message_bytes[phase-1]:0,want=phase<4?d->message_bytes[phase]:0;
        size_t on=0,kn=0,idn=0;
        int rc=d->step(phase%2?b:a,d->session_bytes,in,n,out,want,&on,phase%2?kb:ka,16,&kn,peer,16,&idn);
        if(rc!=(phase<3?PQC_KEX_MORE:PQC_KEX_DONE)||on!=want||kn!=(phase<3?0u:16u)||idn!=kn)goto done;
        if(phase>=3&&memcmp(peer,phase==3?ca.ida:ca.idb,16))goto done;
    }
    result=memcmp(ka,kb,16)!=0;
done:
    d->session_clear(a,d->session_bytes);d->session_clear(b,d->session_bytes);free(a);free(b);return result;
}

#endif

int main(void)
{
#ifdef PQC_NGCC_LINK_TEST_AFS_KEX
    if(test_afs_kex())return 1;
#endif
    const pqc_signature *algorithms[] = {
#ifdef PQC_NGCC_LINK_TEST_DOVE
        pqc_ngcc_dove_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_VDOO
        pqc_ngcc_vdoo_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_FLEXTREE
        pqc_ngcc_flextree_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_OCTARINE
        pqc_ngcc_octarine_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_QINGLUAN
        pqc_ngcc_qingluan_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_COMPASS_SIG
        pqc_ngcc_compass_sig_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_CEDRUS_C
        pqc_ngcc_cedrus_c_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_CEDRUS_ALPHA
        pqc_ngcc_cedrus_alpha_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_CHINITH
        pqc_ngcc_chinith_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_GALAS
        pqc_ngcc_galas_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_GREATWALL
        pqc_ngcc_greatwall_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_PHOENIX
        pqc_ngcc_phoenix_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_AIGIS_SIG
        pqc_ngcc_aigis_sig_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_TSUOV
        pqc_ngcc_tsuov_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_SNOVA
        pqc_snova_r3_algorithm(),
#endif
        NULL
    };
    for (size_t i = 0; algorithms[i] != NULL; ++i)
        if (signature_roundtrip(algorithms[i]))
            return 1;
    const pqc_kem *kems[] = {
#ifdef PQC_NGCC_LINK_TEST_AIGIS
        pqc_ngcc_aigis_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_BWKEM
        pqc_ngcc_bwkem_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_FROST
        pqc_ngcc_frost_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_NTRE
        pqc_ngcc_ntre_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_DTRULIGHT
        pqc_ngcc_dtrulight_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_MITO
        pqc_ngcc_mito_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_ZEN
        pqc_ngcc_zen_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_COMPASS
        pqc_ngcc_compass_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_LORE
        pqc_ngcc_lore_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_NEV
        pqc_ngcc_nev_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_CTL
        pqc_ngcc_ctl_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_VIPER
        pqc_ngcc_viper_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_RUDRAKSH
        pqc_ngcc_rudraksh_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_HARE
        pqc_ngcc_hare_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_TRIQ_KEM
        pqc_ngcc_triq_kem_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_QUBE
        pqc_ngcc_qube_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_SCABBARD
        pqc_ngcc_scabbard_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_OAEP
        pqc_ngcc_oaep_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_DKEM
        pqc_ngcc_dkem_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_WEAVER
        pqc_ngcc_weaver_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_POLARLAC
        pqc_ngcc_polarlac_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_FLIT
        pqc_ngcc_flit_algorithm(),
#endif
#ifdef PQC_NGCC_LINK_TEST_SCLOUD
        pqc_ngcc_scloud_algorithm(),
#endif
        NULL
    };
    for (size_t i = 0; kems[i] != NULL; ++i)
        if (kem_roundtrip(kems[i]))
            return 1;
#ifdef PQC_NGCC_LINK_TEST_NEV_AKE
    if(kex_roundtrip(pqc_ngcc_nev_ake_algorithm(),0))return 1;
#endif
#ifdef PQC_NGCC_LINK_TEST_TRIQ_KEX
    if(kex_roundtrip(pqc_ngcc_triq_kex_algorithm(),1))return 1;
#endif
#ifdef PQC_NGCC_LINK_TEST_CRETAKE
    if(kex_roundtrip(pqc_ngcc_cretake_algorithm(),0))return 1;
#endif
    return 0;
}
