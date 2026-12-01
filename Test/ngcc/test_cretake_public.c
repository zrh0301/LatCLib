/* Installed/public headers only. No caller-provided identity names exist in
 * this profile; application authentication of the public keys is external. */
#include "core/pqc_kex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void)
{
    const pqc_kex *d=pqc_ngcc_cretake_algorithm();
    if(!d||d->identity_bytes||strcmp(d->name,"CreTAKE-K2K-PLAC512Star-fixed"))return 1;
    uint8_t *a=malloc(d->session_bytes),*b=malloc(d->session_bytes);
    uint8_t *pa=malloc(d->public_key_bytes),*pb=malloc(d->public_key_bytes),*sa=malloc(d->secret_key_bytes),*sb=malloc(d->secret_key_bytes);
    uint8_t *m1=malloc(d->message_bytes[0]),*m2=malloc(d->message_bytes[1]),*ka=malloc(d->shared_secret_bytes),*kb=malloc(d->shared_secret_bytes);
    int rc=1;size_t on,kn;
    if(!a||!b||!pa||!pb||!sa||!sb||!m1||!m2||!ka||!kb)goto cleanup;
    if(d->keypair(pa,d->public_key_bytes,sa,d->secret_key_bytes)||d->keypair(pb,d->public_key_bytes,sb,d->secret_key_bytes)||
       d->session_init(a,d->session_bytes,0,sa,d->secret_key_bytes,pb,d->public_key_bytes,NULL,0,NULL,0)||
       d->session_init(b,d->session_bytes,1,sb,d->secret_key_bytes,pa,d->public_key_bytes,NULL,0,NULL,0))goto cleanup;
    if(d->step(a,d->session_bytes,NULL,0,m1,d->message_bytes[0],&on,NULL,0,&kn)!=PQC_KEX_MORE||on!=d->message_bytes[0]||kn)goto cleanup;
    if(d->step(b,d->session_bytes,m1,d->message_bytes[0],m2,d->message_bytes[1],&on,kb,d->shared_secret_bytes,&kn)!=PQC_KEX_DONE||on!=d->message_bytes[1]||kn!=d->shared_secret_bytes)goto cleanup;
    if(d->step(a,d->session_bytes,m2,d->message_bytes[1],NULL,0,&on,ka,d->shared_secret_bytes,&kn)!=PQC_KEX_DONE||on||kn!=d->shared_secret_bytes||memcmp(ka,kb,d->shared_secret_bytes))goto cleanup;
    rc=0;
cleanup:
    d->session_clear(a,d->session_bytes);d->session_clear(b,d->session_bytes);
    free(a);free(b);free(pa);free(pb);free(sa);free(sb);free(m1);free(m2);free(ka);free(kb);
    if(!rc)puts("CreTAKE fixed: public-only two-flight exchange passed");
    return rc;
}
