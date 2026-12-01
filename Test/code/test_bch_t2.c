#include "code/bch_t2.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"BCH t2 line%d\n",__LINE__);return 1;}}while(0)
static void flip(uint8_t *word,unsigned i){word[i/8]^=(uint8_t)(1u<<(7-(i&7)));}
static unsigned oracle_parity(const uint8_t *data,size_t bytes,unsigned m)
{
    uint8_t bits[128]={0};unsigned degree=2*m,g=m==5?0x769:0x4377;
    for(size_t i=0;i<bytes*8;++i)bits[i]=(data[i/8]>>(7-(i&7)))&1;
    for(size_t i=0;i<bytes*8;++i)if(bits[i])for(unsigned j=0;j<=degree;++j)bits[i+j]^=(g>>(degree-j))&1;
    unsigned out=0;for(unsigned j=0;j<degree;++j)out=2*out+bits[bytes*8+j];return out<<(16-degree);
}
int main(void)
{
    uint8_t data[14],word[16],altered[16],got[14],alias[16],guard[2];unsigned long cases=0;unsigned detected=0;
    for(unsigned m=5;m<=7;m+=2)for(size_t bytes=1;bytes<=(m==5?2u:14u);++bytes){
        unsigned length=(unsigned)bytes*8+2*m;
        for(unsigned trial=0;trial<2;++trial){
            for(size_t i=0;i<bytes;++i)data[i]=(uint8_t)(trial?13+71*i:0);
            memcpy(word,data,bytes);CHECK(!pqc_bch_t2_encode(word+bytes,data,bytes,m));
            unsigned parity=oracle_parity(data,bytes,m);CHECK(word[bytes]==parity>>8&&word[bytes+1]==(parity&255));
            CHECK(!pqc_bch_t2_decode(got,word,bytes,m)&&!memcmp(got,data,bytes));
            for(unsigned i=0;i<length;++i){
                memcpy(altered,word,bytes+2);flip(altered,i);
                CHECK(!pqc_bch_t2_decode(got,altered,bytes,m)&&!memcmp(got,data,bytes));++cases;
                for(unsigned j=i+1;j<length;++j){
                    flip(altered,j);CHECK(!pqc_bch_t2_decode(got,altered,bytes,m)&&!memcmp(got,data,bytes));++cases;
                    flip(altered,j);
                }
            }
            memcpy(alias,word,bytes+2);flip(alias,0);flip(alias,length-1);
            CHECK(!pqc_bch_t2_decode(alias,alias,bytes,m)&&!memcmp(alias,data,bytes));
            memcpy(altered,word,bytes+2);altered[bytes+1]|=(uint8_t)((1u<<(16-2*m))-1);
            CHECK(!pqc_bch_t2_decode(got,altered,bytes,m)&&!memcmp(got,data,bytes));
            /* Beyond-radius errors may be detected or miscorrect. Verify every
             * reported failure preserves the received message, not a promise
             * to detect all triples. */
            for(unsigned i=2;i<length;++i){
                memcpy(altered,word,bytes+2);flip(altered,0);flip(altered,1);flip(altered,i);
                int rc=pqc_bch_t2_decode(got,altered,bytes,m);CHECK(rc==0||rc==1);
                if(rc){++detected;CHECK(!memcmp(got,altered,bytes));}
            }
        }
    }
    memset(got,0xa5,sizeof(got));memset(guard,0xa5,sizeof(guard));
    CHECK(pqc_bch_t2_decode(got,word,0,5)==-1&&got[0]==0xa5);
    CHECK(pqc_bch_t2_decode(got,word,3,5)==-1&&got[0]==0xa5);
    CHECK(pqc_bch_t2_decode(got,word,15,7)==-1&&got[0]==0xa5);
    CHECK(pqc_bch_t2_decode(got,word,1,6)==-1&&got[0]==0xa5);
    CHECK(pqc_bch_t2_decode(NULL,word,1,5)==-1&&pqc_bch_t2_decode(got,NULL,1,5)==-1);
    CHECK(pqc_bch_t2_encode(guard,data,0,5)==-1&&guard[0]==0xa5&&guard[1]==0xa5);
    CHECK(pqc_bch_t2_encode(NULL,data,1,5)==-1&&pqc_bch_t2_encode(guard,NULL,1,5)==-1);
    CHECK(detected>0);
    printf("BCH t2: %lu all single/double errors across16 shortened lengths, independent generator division, aliases/padding and%u detected triple boundaries pass\n",cases,detected);return 0;
}
