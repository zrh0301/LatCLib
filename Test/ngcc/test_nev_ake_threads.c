#include "core/pqc_kex.h"
#include "util/secure_clear.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

typedef struct { unsigned id; int failed; } job;
static int zero(const uint8_t *p,size_t n)
{for(size_t i=0;i<n;++i)if(p[i])return 0;return 1;}
static void run(job *j)
{
    const pqc_kex *k=pqc_ngcc_nev_ake_algorithm();
    uint8_t pka[672],pkb[672],ska[1360],skb[1360],m1[1344],m2[1344],ka[16],kb[16];
    uint8_t ida[16]={1},idb[16]={2};
    uint8_t *a=malloc(k->session_bytes),*b=malloc(k->session_bytes);
    j->failed=1;ida[1]=(uint8_t)j->id;idb[1]=(uint8_t)j->id;
    if(!a||!b)goto done;
    for(unsigned trial=0;trial<8;++trial) {
        size_t n=0,s=0;
        if(k->keypair(pka,672,ska,1360)||k->keypair(pkb,672,skb,1360)||
           k->session_init(a,k->session_bytes,PQC_KEX_INITIATOR,ska,1360,pkb,672,ida,16,idb,16)||
           k->session_init(b,k->session_bytes,PQC_KEX_RESPONDER,skb,1360,pka,672,ida,16,idb,16)||
           k->step(a,k->session_bytes,NULL,0,m1,1344,&n,NULL,0,&s)!=PQC_KEX_MORE||n!=1344||s!=0||
           k->step(b,k->session_bytes,m1,1344,m2,1344,&n,kb,16,&s)!=PQC_KEX_DONE||n!=1344||s!=16||
           k->step(a,k->session_bytes,m2,1344,NULL,0,&n,ka,16,&s)!=PQC_KEX_DONE||n!=0||s!=16||
           memcmp(ka,kb,16)||!zero(a,k->session_bytes)||!zero(b,k->session_bytes)||
           k->step(a,k->session_bytes,m2,1344,NULL,0,&n,ka,16,&s)!=PQC_KEX_ERROR||n||s)
            goto done;
    }
    j->failed=0;
done:
    k->session_clear(a,k->session_bytes);k->session_clear(b,k->session_bytes);
    pqc_secure_clear(ska,sizeof(ska));pqc_secure_clear(skb,sizeof(skb));
    free(a);free(b);
}
#ifdef _WIN32
static DWORD WINAPI worker(LPVOID p){run(p);return 0;}
#else
static void *worker(void *p){run(p);return NULL;}
#endif
int main(void)
{
    enum {N=4};job jobs[N];unsigned started=0;int failed=0;
#ifdef _WIN32
    HANDLE threads[N];
    for(unsigned i=0;i<N;++i){jobs[i]=(job){i,1};threads[i]=CreateThread(NULL,0,worker,&jobs[i],0,NULL);if(!threads[i])break;++started;}
    for(unsigned i=0;i<started;++i){WaitForSingleObject(threads[i],INFINITE);CloseHandle(threads[i]);}
#else
    pthread_t threads[N];
    for(unsigned i=0;i<N;++i){jobs[i]=(job){i,1};if(pthread_create(&threads[i],NULL,worker,&jobs[i]))break;++started;}
    for(unsigned i=0;i<started;++i)if(pthread_join(threads[i],NULL))failed=1;
#endif
    if(started!=N)failed=1;
    for(unsigned i=0;i<started;++i)failed|=jobs[i].failed;
    if(!failed)puts("NEV-AKE: 4 concurrent workers, 32 independent exchanges, completion erasure and reuse refusal PASS");
    return failed;
}
