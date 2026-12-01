/* Independent byte-oriented reference composition using the existing one-shot
 * pseudoXOF, compared with the new bounded streaming frontend. */
#include <stdio.h>
#include <string.h>
#include "ngcc/auxfunc.h"
#include "reference/symmetric.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"COMPASS stream line %d\n",__LINE__);return 1;}}while(0)
static int expected(uint8_t *out,size_t outlen,const uint8_t *in,size_t len)
{
    uint8_t buf[512],tmp[32];size_t have=0;
    for(size_t i=0;i<len;i++){
        if(have==512){if(pseudoXOF(256,buf,4096,tmp))return 1;memcpy(buf,tmp,32);have=32;}
        buf[have++]=in[i];
    }
    return pseudoXOF(outlen*8,buf,have*8,out);
}
static int expected_stream(uint8_t *out,size_t n,const uint8_t *seed,size_t seedlen,uint16_t nonce)
{
    uint8_t input[70];memcpy(input,seed,seedlen);input[seedlen]=(uint8_t)nonce;input[seedlen+1]=(uint8_t)(nonce>>8);
    size_t initial=seedlen==SEEDBYTES?2048:1024;
    if(n<initial)initial=n;
    if(pseudoXOF(initial*8,input,(seedlen+2)*8,out))return 1;
    for(size_t pos=initial;pos<n;pos+=32){
        uint32_t ctr=(uint32_t)(pos/32)+1;
        for(unsigned j=0;j<4;j++)input[seedlen+2+j]=(uint8_t)(ctr>>(24-8*j));
        size_t take=n-pos;if(take>32)take=32;
        if(pseudoXOF(take*8,input,(seedlen+6)*8,out+pos))return 1;
    }
    return 0;
}
int main(void)
{
    uint8_t input[4097],want[3000],got[3000];
    const size_t lengths[]={0,1,31,32,33,135,136,137,511,512,513,1024,4097};
    for(size_t i=0;i<sizeof(input);i++)input[i]=(uint8_t)(i*29+17);
    for(unsigned k=0;k<sizeof(lengths)/sizeof(lengths[0]);k++){
        size_t n=lengths[k];cs_operation op={0};keccak_state s;
        CHECK(!expected(want,sizeof(want),input,n));
        shake256_init(&s,&op);
        for(size_t pos=0;pos<n;){size_t take=n-pos;if(take>37)take=37;shake256_absorb(&s,input+pos,take);pos+=take;}
        shake256_finalize(&s);
        for(size_t pos=0;pos<sizeof(got);){size_t take=sizeof(got)-pos;if(take>136)take=136;shake256_squeeze(got+pos,take,&s);pos+=take;}
        CHECK(!op.failed&&!memcmp(got,want,sizeof(got)));state_cleanup(&s);
    }
    for(unsigned which=0;which<2;which++){
        cs_operation op={0};keccak_state s;
        CHECK(!expected_stream(want,sizeof(want),input,which?CRHBYTES:SEEDBYTES,65535));
        if(which)stream256_init(&s,input,65535,&op);else stream128_init(&s,input,65535,&op);
        for(size_t pos=0;pos<sizeof(got);){size_t take=sizeof(got)-pos;if(take>173)take=173;shake256_squeeze(got+pos,take,&s);pos+=take;}
        CHECK(!op.failed&&!memcmp(got,want,sizeof(got)));state_cleanup(&s);
    }
    cs_operation op={0};keccak_state s;
    shake256_absorb_once(&s,input,32,&op);s.counter=UINT32_MAX;
    shake256_squeeze(got,32,&s);CHECK(!op.failed&&s.exhausted);
    memset(got,0xa5,33);shake256_squeeze(got,33,&s);CHECK(op.failed);
    for(unsigned i=0;i<33;i++)CHECK(got[i]==0);
    shake256_init(&s,&op);CHECK(op.failed);state_cleanup(&s);
    puts("COMPASS streaming: independent counter domains, 512-byte compression, continuation, stream tails and exhaustion passed");
    return 0;
}
