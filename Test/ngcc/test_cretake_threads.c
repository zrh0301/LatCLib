#include "test_cretake_common.h"
#include <pthread.h>
typedef struct{int failed;} worker;
static void *run(void *arg)
{
    worker *w=arg;fixture f;if(setup(&f)){w->failed=1;return NULL;}
    for(unsigned i=0;i<3;++i)if(restart(&f)||flight(&f,0)||flight(&f,1)||flight(&f,2)||memcmp(f.ka,f.kb,128)||!all(f.a,f.d->session_bytes,0)||!all(f.b,f.d->session_bytes,0)){w->failed=1;break;}
    cleanup(&f);return NULL;
}
int main(void)
{
    pthread_t t[4];worker w[4]={{0},{0},{0},{0}};int bad=0;
    for(unsigned i=0;i<4;++i)if(pthread_create(t+i,NULL,run,w+i))return 1;
    for(unsigned i=0;i<4;++i){if(pthread_join(t[i],NULL))bad=1;bad|=w[i].failed;}
    if(!bad)puts("CreTAKE: 4 workers, 12 independent public exchanges and terminal erasure passed");
    return bad;
}
