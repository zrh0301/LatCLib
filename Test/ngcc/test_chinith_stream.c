#include "random_oracle.h"
#include "sig_impl_internal.h"
#include "ngcc/auxfunc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x);return 1; } } while(0)
int main(void) {
    uint8_t msg[8193], ref[128], got[128];
    const size_t lens[] = {0,1,31,55,56,63,64,65,127,128,255,256,1023,1024,4096,8192};
    const size_t outs[] = {20,32,64,68,108};
    size_t checked = 0;
    for (size_t i=0;i<sizeof(msg);++i) msg[i]=(uint8_t)(i*73u+19u);
    for(size_t li=0;li<sizeof(lens)/sizeof(lens[0]);++li) {
        const size_t n=lens[li]; const uint8_t save=msg[n];msg[n]=7;
        for(size_t oi=0;oi<5;++oi) {
            const size_t out=outs[oi];
            CHECK((out==32?sm3hash(256,msg,(n+1u)*8,ref):out==64?pseudohash(512,msg,(n+1u)*8,ref):pseudoXOF(out*8,msg,(n+1u)*8,ref))==0);
            for(size_t split=0;split<5;++split) {
                chinith_operation op={0};new_hash_context_t h;new_hash_init(&h,&op,out==64);
                size_t off=0;const size_t step=split==0?n+1:split==1?1:split==2?31:split==3?64:129;
                while(off<n){size_t take=n-off<step?n-off:step;new_hash_update(&h,msg+off,take);off+=take;}
                new_hash_update(&h,NULL,0);new_hash_final(&h,7,out);
                new_hash_squeeze(&h,got,out/2);new_hash_squeeze(&h,got+out/2,out-out/2);
                CHECK(!op.failed);CHECK(memcmp(got,ref,out)==0);new_hash_clear(&h);++checked;
            }
        }
        msg[n]=save;
    }
    {
        params_t p={0};p.lambda_f_bytes=20;
        chinith_operation op={0};H2_context_t h;H2_init(&h,&op);H2_update(&h,msg,128);
        uint8_t lanes[4][20], *ptr[4]={lanes[0],lanes[1],lanes[2],lanes[3]};
        H2_3_final_u32_le_batch4(&p,&h,UINT32_MAX-3,ptr,4);
        for(unsigned i=0;i<4;++i){uint32_t c=UINT32_MAX-3+i;uint8_t in[133];memcpy(in,msg,128);for(unsigned j=0;j<4;++j)in[128+j]=(uint8_t)(c>>(8*j));in[132]=11;CHECK(pseudoXOF(160,in,sizeof(in)*8,ref)==0);CHECK(memcmp(ref,lanes[i],20)==0);}
        CHECK(!op.failed);H2_3_final_u32_le_batch4(&p,&h,UINT32_MAX,ptr,2);CHECK(op.failed);new_hash_clear(&h);
    }
    {
        chinith_operation op={0};new_hash_context_t h;new_hash_init(&h,&op,0);
        new_hash_update(&h,msg,SIZE_MAX);CHECK(op.failed);new_hash_clear(&h);
    }
    {
        chinith_operation op={0}; params_t p=*sm4th_params_d3_f();p.op=&op;
        uint8_t chall2[68]={0},a0[20]={0},coeff[40]={0},ctr[4]={0},base[20],value[20],transcript[133];
        hash_challenge_3(&p,base,chall2,a0,coeff,ctr,160);
        for(unsigned bit=0;bit<480;++bit) {
            uint8_t *part=bit<160?a0:coeff;unsigned index=bit<160?bit:bit-160;
            part[index/8]^=(uint8_t)(1u<<(index%8));
            hash_challenge_3(&p,value,chall2,a0,coeff,ctr,160);
            CHECK(!op.failed && memcmp(value,base,20)!=0);
            memcpy(transcript,chall2,68);memcpy(transcript+68,a0,20);memcpy(transcript+88,coeff,40);
            memcpy(transcript+128,ctr,4);transcript[132]=11;
            CHECK(pseudoXOF(160,transcript,sizeof(transcript)*8,ref)==0 && memcmp(ref,value,20)==0);
            part[index/8]^=(uint8_t)(1u<<(index%8));
        }
        uint32_t counter=UINT32_MAX-7;CHECK(signature_next_ctr_batch(&counter));
        CHECK(counter==UINT32_MAX-3 && !signature_next_ctr_batch(&counter) && counter==UINT32_MAX-3);
    }
    printf("%zu independent streaming cases; 480 coefficient-binding cases, counter boundaries and rejected length passed\n",checked);return 0;
}
