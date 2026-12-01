#include "../../alg/ngcc_polarlac/internal.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static void *worker(void *arg){(void)arg;const pqc_kem *d=pqc_ngcc_polarlac_algorithm();
    for(unsigned trial=0;trial<3;++trial){uint8_t pk[2522],sk[6682],ct[2970],ss[64],got[64];
        if(d->keypair(pk,sk)||d->encaps(ct,ss,pk)||d->decaps(got,ct,sk)||memcmp(ss,got,64))return (void*)(uintptr_t)1;}
    return NULL;
}
int main(void){pthread_t threads[4];unsigned made=0;int rc=0;
    for(;made<4;++made)if(pthread_create(&threads[made],NULL,worker,NULL)){rc=1;break;}
    for(unsigned i=0;i<made;++i){void *result=NULL;if(pthread_join(threads[i],&result)||result)rc=1;}
    if(!rc)puts("POLARLAC: four workers and twelve independent public KEM exchanges passed");
    return rc;
}
