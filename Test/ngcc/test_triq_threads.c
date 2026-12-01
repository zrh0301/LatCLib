#include "core/pqc_kem.h"
#include "../../alg/ngcc_triq_kex/internal.h"
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
extern const pqc_kem *pqc_ngcc_triq_kem_algorithm(void);
typedef struct {int failed;} worker;
static void *run(void *ptr)
{
    worker *w=ptr;const pqc_kem *kem=pqc_ngcc_triq_kem_algorithm();const pqc_kex *kex=pqc_ngcc_triq_kex_algorithm();
    uint8_t pk[2054],sk[2134],pkb[2054],skb[2134],c[4086],ka[16],kb[16],m1[6148],m2[8180];
    uint8_t *a=malloc(kex->session_bytes),*b=malloc(kex->session_bytes);if(!a||!b){w->failed=1;free(a);free(b);return NULL;}
    for(unsigned i=0;i<4&&!w->failed;++i) {
        if(kem->keypair(pk,sk)||kem->encaps(c,ka,pk)||kem->decaps(kb,c,sk)||memcmp(ka,kb,16)){w->failed=1;break;}
        if(kex->keypair(pk,2054,sk,2134)||kex->keypair(pkb,2054,skb,2134)||
           kex->session_init(a,kex->session_bytes,0,sk,2134,pkb,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4)||
           kex->session_init(b,kex->session_bytes,1,skb,2134,pk,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4)){w->failed=1;break;}
        size_t on,kn;
        if(kex->step(a,kex->session_bytes,NULL,0,m1,6148,&on,NULL,0,&kn)!=PQC_KEX_MORE||
           kex->step(b,kex->session_bytes,m1,6148,m2,8180,&on,kb,16,&kn)!=PQC_KEX_DONE||
           kex->step(a,kex->session_bytes,m2,8180,NULL,0,&on,ka,16,&kn)!=PQC_KEX_DONE||memcmp(ka,kb,16)){w->failed=1;break;}
        for(size_t j=0;j<kex->session_bytes;++j)if(a[j]||b[j])w->failed=1;
        if(kex->step(a,kex->session_bytes,m2,8180,NULL,0,&on,ka,16,&kn)!=PQC_KEX_ERROR||on||kn)w->failed=1;
    }
    kex->session_clear(a,kex->session_bytes);kex->session_clear(b,kex->session_bytes);free(a);free(b);return NULL;
}
int main(void)
{
    pthread_t threads[4];worker workers[4]={{0},{0},{0},{0}};
    for(unsigned i=0;i<4;++i)if(pthread_create(&threads[i],NULL,run,&workers[i]))return 1;
    int failed=0;for(unsigned i=0;i<4;++i){if(pthread_join(threads[i],NULL))failed=1;failed|=workers[i].failed;}
    if(!failed)puts("TriQ: 4 concurrent workers, 16 KEM + 16 KEX exchanges, terminal wipe/reuse passed");
    return failed;
}
