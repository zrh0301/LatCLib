#include "test_polarlac_common.h"
#include "ngcc/auxfunc.h"
int main(void)
{
    uint8_t pb[2524],sb[6684],cb[2972],kb[66],gb[66];
    uint8_t *pk=pb+1,*sk=sb+1,*ct=cb+1,*ss=kb+1,*got=gb+1;
    const unsigned positions[]={0,1,1228,1229,2457,2458,2600,2969};
    unsigned rejected=0;
    for(unsigned trial=0;trial<8;++trial){
        random_state r={trial+23,0,0};
        memset(pb,0xa5,sizeof pb);memset(sb,0xa5,sizeof sb);memset(cb,0xa5,sizeof cb);memset(kb,0xa5,sizeof kb);memset(gb,0xa5,sizeof gb);
        CHECK(!pqc_polarlac_keypair_with_rng(pk,2522,sk,6682,test_random,&r));
        CHECK(!pqc_polarlac_encaps_with_rng(ct,2970,ss,64,pk,2522,test_random,&r));
        CHECK(!pqc_polarlac_decaps_checked(got,64,ct,2970,sk,6682)&&!memcmp(got,ss,64));
        for(unsigned j=0;j<sizeof positions/sizeof positions[0];++j){
            uint8_t input[3034],expected[64];ct[positions[j]]^=1;
            CHECK(!pqc_polarlac_decaps_checked(got,64,ct,2970,sk,6682));
            memcpy(input,sk+6618,64);memcpy(input+64,ct,2970);
            CHECK(!pseudoXOF(512,input,sizeof input*8,expected));
            CHECK(!memcmp(got,expected,64)&&memcmp(got,ss,64));ct[positions[j]]^=1;++rejected;
        }
        CHECK(pb[0]==0xa5&&pb[2523]==0xa5&&sb[0]==0xa5&&sb[6683]==0xa5&&cb[0]==0xa5&&cb[2971]==0xa5&&kb[0]==0xa5&&kb[65]==0xa5&&gb[0]==0xa5&&gb[65]==0xa5);
    }
    uint8_t p[2524],s[6684],c[2972],k[66];random_state r={29,0,0};
    memset(p,0xa5,sizeof p);memset(s,0xa5,sizeof s);memset(c,0xa5,sizeof c);memset(k,0xa5,sizeof k);
    const size_t sizes[]={2522,6682,2970,64};
    for(unsigned which=0;which<4;++which){const size_t bad[]={0,1,sizes[which]-1,sizes[which]+1,SIZE_MAX};
        for(unsigned j=0;j<5;++j){size_t n=bad[j];
            if(which==0){CHECK(pqc_polarlac_keypair_with_rng(p,n,s,6682,test_random,&r)==-1);CHECK(pqc_polarlac_encaps_with_rng(c,2970,k,64,pk,n,test_random,&r)==-1);}
            if(which==1){CHECK(pqc_polarlac_keypair_with_rng(p,2522,s,n,test_random,&r)==-1);CHECK(pqc_polarlac_decaps_checked(k,64,ct,2970,sk,n)==-1);}
            if(which==2){CHECK(pqc_polarlac_encaps_with_rng(c,n,k,64,pk,2522,test_random,&r)==-1);CHECK(pqc_polarlac_decaps_checked(k,64,ct,n,sk,6682)==-1);}
            if(which==3){CHECK(pqc_polarlac_encaps_with_rng(c,2970,k,n,pk,2522,test_random,&r)==-1);CHECK(pqc_polarlac_decaps_checked(k,n,ct,2970,sk,6682)==-1);}
        }
    }
    CHECK(pqc_polarlac_keypair_with_rng(NULL,2522,s,6682,test_random,&r)==-1);
    CHECK(pqc_polarlac_keypair_with_rng(p,2522,NULL,6682,test_random,&r)==-1);
    CHECK(pqc_polarlac_encaps_with_rng(NULL,2970,k,64,pk,2522,test_random,&r)==-1);
    CHECK(pqc_polarlac_encaps_with_rng(c,2970,NULL,64,pk,2522,test_random,&r)==-1);
    CHECK(pqc_polarlac_encaps_with_rng(c,2970,k,64,NULL,2522,test_random,&r)==-1);
    CHECK(pqc_polarlac_decaps_checked(NULL,64,ct,2970,sk,6682)==-1);
    CHECK(pqc_polarlac_decaps_checked(k,64,NULL,2970,sk,6682)==-1);
    CHECK(pqc_polarlac_decaps_checked(k,64,ct,2970,NULL,6682)==-1);
    CHECK(!r.calls&&filled(p,sizeof p,0xa5)&&filled(s,sizeof s,0xa5)&&filled(c,sizeof c,0xa5)&&filled(k,sizeof k,0xa5));
    for(unsigned fail=1;fail<=2;++fail){r=(random_state){29,0,fail};memset(p,0xa5,sizeof p);memset(s,0xa5,sizeof s);
        CHECK(pqc_polarlac_keypair_with_rng(p,2522,s,6682,test_random,&r)==-1&&r.calls==fail);
        CHECK(filled(p,2522,0)&&filled(s,6682,0)&&filled(p+2522,2,0xa5)&&filled(s+6682,2,0xa5));
    }
    r=(random_state){29,0,1};CHECK(pqc_polarlac_encaps_with_rng(c,2970,k,64,pk,2522,test_random,&r)==-1);
    CHECK(filled(c,2970,0)&&filled(k,64,0)&&filled(c+2970,2,0xa5)&&filled(k+64,2,0xa5));
    memcpy(p,pk,2522);p[2521]|=0x80;r=(random_state){29,0,0};memset(c,0xa5,sizeof c);memset(k,0xa5,sizeof k);
    CHECK(pqc_polarlac_encaps_with_rng(c,2970,k,64,p,2522,test_random,&r)==-1&&!r.calls&&filled(c,2970,0)&&filled(k,64,0));
    memcpy(s,sk,6682);s[0]=0xff;s[1]=0x7f;memset(k,0xa5,sizeof k);
    CHECK(pqc_polarlac_decaps_checked(k,64,ct,2970,s,6682)==-1&&filled(k,64,0));
    memcpy(s,sk,6682);s[4096+2521]|=0x80;memset(k,0xa5,sizeof k);
    CHECK(pqc_polarlac_decaps_checked(k,64,ct,2970,s,6682)==-1&&filled(k,64,0));
    CHECK(filled(c+2970,2,0xa5)&&filled(k+64,2,0xa5));
    printf("POLARLAC: 8 roundtrips, %u exact implicit rejections, unaligned buffers/guards, exact lengths/NULL, key encoding and RNG clearing passed\n",rejected);return 0;
}
