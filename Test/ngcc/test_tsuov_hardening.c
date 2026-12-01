/* Ordinary regressions only: entropy failure and two honest concurrent
 * verifications. Link the static TSUOV library and wrap pqc_randombytes plus
 * pqc_ngcc_tsuov_core_verify. The latter always calls the real cryptographic
 * verifier; its barrier only observes simultaneous workspace ownership. */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "core/pqc_signature.h"
#include "util/rand.h"
#include "util/secure_clear.h"
#include "tsuov_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#include <errno.h>
#endif

const pqc_signature *pqc_ngcc_tsuov_algorithm(void);
static int fail_entropy;
static unsigned entropy_requests;
int __real_pqc_randombytes(uint8_t *,size_t,pqc_rng_func,void *);
int __wrap_pqc_randombytes(uint8_t *out,size_t n,pqc_rng_func rng,void *ctx)
{
    if(fail_entropy) {
        ++entropy_requests;
        memset(out,0x66,n);
        return -1;
    }
    return __real_pqc_randombytes(out,n,rng,ctx);
}

static int gate_enabled,gate_aborted;
static unsigned arrived;
static const void *p3_address[2];
#ifdef _WIN32
static CRITICAL_SECTION gate_mutex;
static CONDITION_VARIABLE gate_condition;
static void gate_lock(void) { EnterCriticalSection(&gate_mutex); }
static void gate_unlock(void) { LeaveCriticalSection(&gate_mutex); }
static void gate_wake(void) { WakeAllConditionVariable(&gate_condition); }
static int gate_wait(void)
{ return SleepConditionVariableCS(&gate_condition,&gate_mutex,10000) ? 0 : -1; }
#else
static pthread_mutex_t gate_mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_condition=PTHREAD_COND_INITIALIZER;
static void gate_lock(void) { (void)pthread_mutex_lock(&gate_mutex); }
static void gate_unlock(void) { (void)pthread_mutex_unlock(&gate_mutex); }
static void gate_wake(void) { (void)pthread_cond_broadcast(&gate_condition); }
static int gate_wait(void)
{
    struct timespec deadline;
    if(clock_gettime(CLOCK_REALTIME,&deadline)) return -1;
    deadline.tv_sec+=10;
    return pthread_cond_timedwait(&gate_condition,&gate_mutex,&deadline)==0 ? 0 : -1;
}
#endif

int __real_pqc_ngcc_tsuov_core_verify(const TSUOV_SEED,const TSUOV_P3,
                                     const uint8_t *,size_t,const TSUOV_SIGNATURE);
int __wrap_pqc_ngcc_tsuov_core_verify(const TSUOV_SEED seed_pk,const TSUOV_P3 P3,
                                     const uint8_t *message,size_t n,
                                     const TSUOV_SIGNATURE signature)
{
    if(gate_enabled) {
        gate_lock();
        unsigned slot=arrived++;
        if(slot<2) p3_address[slot]=(const void *)P3;
        else gate_aborted=1;
        if(arrived==2 || gate_aborted) gate_wake();
        while(arrived<2 && !gate_aborted) {
            if(gate_wait()) { gate_aborted=1;gate_wake(); }
        }
        gate_unlock();
    }
    return __real_pqc_ngcc_tsuov_core_verify(seed_pk,P3,message,n,signature);
}

typedef struct {
    const pqc_signature *api;
    uint8_t *pk,*sk,*signed_message,*opened;
    uint8_t message[32];
    size_t signed_length;
    int valid;
} verify_job;
static void run_verify(verify_job *job)
{
    size_t n=0;
    job->valid=job->api->open(job->opened,&n,job->signed_message,job->signed_length,job->pk)==0 &&
               n==sizeof(job->message) && !memcmp(job->opened,job->message,n);
}
#ifdef _WIN32
static DWORD WINAPI worker(LPVOID p) { run_verify((verify_job *)p);return 0; }
#else
static void *worker(void *p) { run_verify((verify_job *)p);return NULL; }
#endif
static int unchanged(const uint8_t *p,size_t n)
{ for(size_t i=0;i<n;++i) if(p[i]!=0xa5) return 0;return 1; }

int main(void)
{
    const pqc_signature *api=pqc_ngcc_tsuov_algorithm();
    const size_t capacity=api->signature_bytes+32;
    verify_job jobs[2]={{0}};
    uint8_t *fault_output=NULL;
    unsigned started=0;
    int failed=1;
#ifdef _WIN32
    HANDLE threads[2];
    InitializeCriticalSection(&gate_mutex);
    InitializeConditionVariable(&gate_condition);
#else
    pthread_t threads[2];
#endif
    /* Fixture creation is sequential: this test does not claim that global
     * TSUOV signing/keygen RNG state supports concurrent producers. */
    for(unsigned i=0;i<2;++i) {
        verify_job *j=&jobs[i];
        j->api=api;
        j->pk=malloc(api->public_key_bytes); j->sk=malloc(api->secret_key_bytes);
        j->signed_message=malloc(capacity); j->opened=malloc(capacity);
        memset(j->message,(int)(17+i),sizeof(j->message));
        if(!j->pk || !j->sk || !j->signed_message || !j->opened ||
           api->keypair(j->pk,j->sk) ||
           api->sign(j->signed_message,&j->signed_length,j->message,sizeof(j->message),j->sk)) goto cleanup;
        run_verify(j);
        if(!j->valid) goto cleanup;
    }
    fault_output=malloc(capacity);
    if(!fault_output) goto cleanup;
    memset(fault_output,0xa5,capacity);
    size_t fault_length=123;
    fail_entropy=1;
    int sign_rc=api->sign(fault_output,&fault_length,jobs[0].message,sizeof(jobs[0].message),jobs[0].sk);
    fail_entropy=0;
    int entropy_ok=entropy_requests>0 && sign_rc!=0 && fault_length==123 && unchanged(fault_output,capacity);
    printf("TSUOV entropy regression: requests=%u sign_rc=%d output_unchanged=%d length_unchanged=%d\n",
           entropy_requests,sign_rc,unchanged(fault_output,capacity),fault_length==123);
    failed=!entropy_ok;
    gate_enabled=1;
    jobs[0].valid=jobs[1].valid=0;
    for(;started<2;++started) {
#ifdef _WIN32
        threads[started]=CreateThread(NULL,0,worker,&jobs[started],0,NULL);
        if(threads[started]==NULL) break;
#else
        if(pthread_create(&threads[started],NULL,worker,&jobs[started])) break;
#endif
    }
    if(started!=2) {
        failed=1;
        gate_lock();gate_aborted=1;gate_wake();gate_unlock();
    }
    for(unsigned i=0;i<started;++i) {
#ifdef _WIN32
        if(WaitForSingleObject(threads[i],INFINITE)!=WAIT_OBJECT_0) failed=1;
        if(!CloseHandle(threads[i])) failed=1;
#else
        if(pthread_join(threads[i],NULL)) failed=1;
#endif
    }
    gate_enabled=0;
    int distinct=arrived==2 && p3_address[0]!=p3_address[1];
    printf("TSUOV honest verification isolation: active_calls=%u distinct_P3=%d valid=%d,%d aborted=%d\n",
           arrived,distinct,jobs[0].valid,jobs[1].valid,gate_aborted);
    failed|=!distinct || !jobs[0].valid || !jobs[1].valid || gate_aborted;
cleanup:
    for(unsigned i=0;i<2;++i) {
        if(jobs[i].sk) pqc_secure_clear(jobs[i].sk,api->secret_key_bytes);
        free(jobs[i].pk);free(jobs[i].sk);free(jobs[i].signed_message);free(jobs[i].opened);
    }
    free(fault_output);
#ifdef _WIN32
    DeleteCriticalSection(&gate_mutex);
#else
    (void)pthread_mutex_destroy(&gate_mutex);
    (void)pthread_cond_destroy(&gate_condition);
#endif
    if(!failed) puts("TSUOV entropy and honest concurrent-verification regressions passed");
    return failed ? 1 : 0;
}
