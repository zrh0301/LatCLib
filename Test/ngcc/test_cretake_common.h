#ifndef PQC_TEST_CRETAKE_COMMON_H
#define PQC_TEST_CRETAKE_COMMON_H
#include "../../alg/ngcc_cretake/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"CreTAKE:%d\n",__LINE__);return 1;}}while(0)
static int all(const void *data,size_t n,unsigned char value)
{const unsigned char *p=data;for(size_t i=0;i<n;++i)if(p[i]!=value)return 0;return 1;}
typedef struct{const pqc_kex *d;uint8_t *a,*b,pa[2522],pb[2522],sa[6682],sb[6682],m1[5492],m2[5428],ka[128],kb[128];} fixture;
static int setup(fixture *f)
{
    f->d=pqc_ngcc_cretake_algorithm();f->a=malloc(f->d->session_bytes);f->b=malloc(f->d->session_bytes);
    if(!f->a||!f->b)return -1;
    return f->d->keypair(f->pa,2522,f->sa,6682)||f->d->keypair(f->pb,2522,f->sb,6682);
}
static int restart(fixture *f)
{return f->d->session_init(f->a,f->d->session_bytes,0,f->sa,6682,f->pb,2522,NULL,0,NULL,0)||f->d->session_init(f->b,f->d->session_bytes,1,f->sb,6682,f->pa,2522,NULL,0,NULL,0);}
static int flight(fixture *f,unsigned stage)
{
    size_t on=0,kn=0;int rc;
    if(stage==0){rc=f->d->step(f->a,f->d->session_bytes,NULL,0,f->m1,5492,&on,NULL,0,&kn);return rc!=0||on!=5492||kn;}
    if(stage==1){rc=f->d->step(f->b,f->d->session_bytes,f->m1,5492,f->m2,5428,&on,f->kb,128,&kn);return rc!=1||on!=5428||kn!=128;}
    rc=f->d->step(f->a,f->d->session_bytes,f->m2,5428,NULL,0,&on,f->ka,128,&kn);return rc!=1||on||kn!=128;
}
static void cleanup(fixture *f)
{f->d->session_clear(f->a,f->d->session_bytes);f->d->session_clear(f->b,f->d->session_bytes);free(f->a);free(f->b);}
#endif
