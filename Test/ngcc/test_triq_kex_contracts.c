#include "../../alg/ngcc_triq_kex/internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do {if(!(x)){fprintf(stderr,"TriQ KEX line %d\n",__LINE__);return 1;}}while(0)
static int fill(const uint8_t *p,size_t n,uint8_t x)
{for(size_t i=0;i<n;++i)if(p[i]!=x)return 0;return 1;}
static int init_pair(const pqc_kex *a,void *sa,void *sb,const uint8_t *ska,const uint8_t *skb,const uint8_t *pka,const uint8_t *pkb)
{
    return a->session_init(sa,a->session_bytes,PQC_KEX_INITIATOR,ska,2134,pkb,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4)||
           a->session_init(sb,a->session_bytes,PQC_KEX_RESPONDER,skb,2134,pka,2054,(const uint8_t*)"ID_A",4,(const uint8_t*)"ID_B",4);
}
int main(void)
{
    const pqc_kex *a=pqc_ngcc_triq_kex_algorithm();
    uint8_t pka[2054],pkb[2054],ska[2134],skb[2134],m1[6148],m2[8180],ka[16],kb[16],bad[8180];
    uint8_t *alloca=malloc(a->session_bytes+2),*allocb=malloc(a->session_bytes+2);
    CHECK(alloca&&allocb);uint8_t *sa=alloca+1,*sb=allocb+1;
    alloca[0]=allocb[0]=alloca[a->session_bytes+1]=allocb[a->session_bytes+1]=0x5a;
    CHECK(a->pass_count==2&&a->message_bytes[0]==6148&&a->message_bytes[1]==8180&&a->identity_bytes==4);
    CHECK(!a->keypair(pka,2054,ska,2134)&&!a->keypair(pkb,2054,skb,2134));
    CHECK(!init_pair(a,sa,sb,ska,skb,pka,pkb));size_t on=0,kn=0;
    CHECK(a->step(sa,a->session_bytes,NULL,0,m1,6148,&on,NULL,0,&kn)==PQC_KEX_MORE&&on==6148&&kn==0);
    CHECK(a->step(sb,a->session_bytes,m1,6148,m2,8180,&on,kb,16,&kn)==PQC_KEX_DONE&&on==8180&&kn==16&&fill(sb,a->session_bytes,0));
    CHECK(a->step(sa,a->session_bytes,m2,8180,NULL,0,&on,ka,16,&kn)==PQC_KEX_DONE&&on==0&&kn==16&&!memcmp(ka,kb,16)&&fill(sa,a->session_bytes,0));
    memset(ka,0xa5,16);on=kn=123;
    CHECK(a->step(sa,a->session_bytes,m2,8180,NULL,0,&on,ka,16,&kn)==PQC_KEX_ERROR&&on==0&&kn==0&&fill(ka,16,0xa5));
    for(unsigned phase=0;phase<3;++phase)for(unsigned which=0;which<4;++which) {
        CHECK(!init_pair(a,sa,sb,ska,skb,pka,pkb));
        if(phase)CHECK(a->step(sa,a->session_bytes,NULL,0,m1,6148,&on,NULL,0,&kn)==PQC_KEX_MORE);
        if(phase==2)CHECK(a->step(sb,a->session_bytes,m1,6148,m2,8180,&on,kb,16,&kn)==PQC_KEX_DONE);
        void *state=phase==1?sb:sa;const uint8_t *in=phase==0?NULL:phase==1?m1:m2;
        size_t ilen=phase==0?0:phase==1?6148:8180,cap=phase==0?6148:phase==1?8180:0;
        uint8_t *out=phase==2?NULL:bad;
        if(which==0)ilen+=1;
        if(which==1){if(phase)ilen-=1;else in=m1;}
        if(which==2){if(phase<2)cap-=1;else cap=0;}
        if(which==3){if(phase<2)out=NULL;else in=NULL;}
        memset(bad,0xa5,sizeof(bad));memset(ka,0xa5,16);on=kn=123;
        size_t kc=(phase==2&&which==2)?15:16;
        CHECK(a->step(state,a->session_bytes,in,ilen,out,cap,&on,ka,kc,&kn)==PQC_KEX_ERROR&&on==0&&kn==0&&fill(state,a->session_bytes,0)&&fill(bad,sizeof(bad),0xa5)&&fill(ka,16,0xa5));
    }
    for(unsigned phase=0;phase<2;++phase)for(unsigned i=0;i<12;++i) {
        CHECK(!init_pair(a,sa,sb,ska,skb,pka,pkb));
        CHECK(a->step(sa,a->session_bytes,NULL,0,m1,6148,&on,NULL,0,&kn)==PQC_KEX_MORE);
        if(phase)CHECK(a->step(sb,a->session_bytes,m1,6148,m2,8180,&on,kb,16,&kn)==PQC_KEX_DONE);
        size_t len=phase?8180:6148;memcpy(bad,phase?m2:m1,len);bad[i<8?i:8+(i-8)*1300]^=1;
        int rc;
        if(!phase) {
            rc=a->step(sb,a->session_bytes,bad,len,m2,8180,&on,kb,16,&kn);
            if(rc==PQC_KEX_DONE)rc=a->step(sa,a->session_bytes,m2,8180,NULL,0,&on,ka,16,&kn);
        } else rc=a->step(sa,a->session_bytes,bad,len,NULL,0,&on,ka,16,&kn);
        CHECK(rc==PQC_KEX_ERROR||(rc==PQC_KEX_DONE&&memcmp(ka,kb,16)));
    }
    CHECK(a->session_init(sa,a->session_bytes,PQC_KEX_INITIATOR,ska,2134,pkb,2054,(const uint8_t*)"ALIC",4,(const uint8_t*)"ID_B",4)!=0&&fill(sa,a->session_bytes,0));
    memset(sa,0xa5,a->session_bytes);a->session_clear(sa,a->session_bytes-1);
    CHECK(fill(sa,a->session_bytes-1,0)&&sa[a->session_bytes-1]==0xa5);
    a->session_clear(sa,a->session_bytes);a->session_clear(sb,a->session_bytes);
    CHECK(alloca[0]==0x5a&&allocb[0]==0x5a&&alloca[a->session_bytes+1]==0x5a&&allocb[a->session_bytes+1]==0x5a);
    free(alloca);free(allocb);puts("TriQ-KEX: public exchange, 12 capacity errors, 24 tampered flights, erasure/reuse and misaligned state passed");return 0;
}
