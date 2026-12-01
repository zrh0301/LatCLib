/* Installed/public-header-only consumer. */
#include "core/pqc_kem.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){const pqc_kem *d=pqc_ngcc_polarlac_algorithm();
    if(!d||strcmp(d->name,"POLARLAC-512-Star-fixed")||d->public_key_bytes!=2522||d->secret_key_bytes!=6682||d->ciphertext_bytes!=2970||d->shared_secret_bytes!=64)return 1;
    uint8_t *pk=malloc(d->public_key_bytes),*sk=malloc(d->secret_key_bytes),*ct=malloc(d->ciphertext_bytes),*ss=malloc(d->shared_secret_bytes),*got=malloc(d->shared_secret_bytes);int rc=1;
    if(!pk||!sk||!ct||!ss||!got)goto cleanup;
    if(d->keypair(pk,sk)||d->encaps(ct,ss,pk)||d->decaps(got,ct,sk)||memcmp(got,ss,d->shared_secret_bytes))goto cleanup;
    rc=0;
cleanup:free(pk);free(sk);free(ct);free(ss);free(got);
    if(!rc)puts("POLARLAC fixed: public-only KEM exchange passed");
    return rc;
}
