#include "test_afs_kex_common.h"
#include <pthread.h>
static void *worker(void *arg)
{
    unsigned which=*(unsigned *)arg;uint8_t seed[64]={0};seed[0]=(uint8_t)which;
    const pqc_post_kex *d=pqc_ngcc_afs_kex_algorithm();
    for(unsigned i=0;i<16;i++){
        afs_fixture f;seed[1]=(uint8_t)i;
        if(afs_setup(&f,seed))return (void *)1;
        for(unsigned j=0;j<5;j++)if(afs_flight(&f,j)){afs_free(&f);return (void *)1;}
        if(memcmp(f.ka,f.kb,16)||!afs_all(f.a,d->session_bytes,0)||!afs_all(f.b,d->session_bytes,0)){afs_free(&f);return (void *)1;}
        size_t on=1,kn=1,in=1;
        if(d->step(f.a,d->session_bytes,NULL,0,f.m1,784,&on,f.ka,16,&kn,f.peer,16,&in)!=PQC_KEX_ERROR||on||kn||in){afs_free(&f);return (void *)1;}
        afs_free(&f);
    }
    return NULL;
}
int main(void)
{
    pthread_t t[4];unsigned ids[4]={1,2,3,4};
    for(unsigned i=0;i<4;i++)if(pthread_create(&t[i],NULL,worker,&ids[i]))return 1;
    for(unsigned i=0;i<4;i++){void *r;if(pthread_join(t[i],&r)||r)return 1;}
    puts("AFS-C128: 4 workers, 64 concurrent exchanges, terminal erasure/reuse rejection passed");return 0;
}
