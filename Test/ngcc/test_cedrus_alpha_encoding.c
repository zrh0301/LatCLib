/* Independent full polynomial-coefficient recurrence and inverse ranking. */
#include <stdio.h>
#include <string.h>
#include "reference/encoding.h"
#include "reference/hash.h"
#include "reference/address.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"CEDRUS-alpha encoding line %d\n",__LINE__);return 1;}}while(0)
static unsigned width(unsigned row){return row<35?18:17;}
static int counts(void)
{
    pqc_u256 row[338],next[338],count;
    memset(row,0,sizeof(row));pqc_u256_set(&row[0],1);
    for(unsigned i=0;i<40;i++){
        for(unsigned s=0;s<338;s++){
            ccalpha_count(&count,i,s);CHECK(!pqc_u256_cmp(&count,&row[s]));
            CHECK(count.limb[3]==0&&(count.limb[2]>>28)==0);
            pqc_u256_zero(&next[s]);
            for(unsigned digit=0;digit<width(i)&&digit<=s;digit++)
                CHECK(!pqc_u256_add_assign(&next[s],&row[s-digit]));
        }
        memcpy(row,next,sizeof(row));
    }
    pqc_u256 domain={{0,0,UINT64_C(1)<<32,0}};
    CHECK(pqc_u256_cmp(&row[337],&domain)>0);
    return 0;
}
static int inverse_check(const uint8_t message[20])
{
    unsigned digits[40],remaining=337;pqc_u256 rank,count;
    pqc_u256_zero(&rank);CHECK(!ccalpha_encode(digits,message));
    for(unsigned row=40;row-->0;){
        unsigned value=digits[39-row];CHECK(value<width(row)&&value<=remaining);
        for(unsigned j=0;j<value;j++){
            ccalpha_count(&count,row,remaining-j);CHECK(!pqc_u256_add_assign(&rank,&count));
        }
        remaining-=value;
    }
    CHECK(remaining==0&&rank.limb[3]==0&&(rank.limb[2]>>32)==0);
    for(unsigned i=0;i<20;i++)CHECK(message[19-i]==(uint8_t)(rank.limb[i/8]>>(8*(i%8))));
    return 0;
}
int main(void)
{
    CHECK(!counts());uint8_t msg[20],bytes[CA_DIGEST_BYTES],digest[32];
    memset(msg,0,sizeof(msg));CHECK(!inverse_check(msg));
    memset(msg,255,sizeof(msg));CHECK(!inverse_check(msg));
    for(unsigned bit=0;bit<160;bit++){
        memset(msg,0,sizeof(msg));msg[bit/8]=(uint8_t)(1u<<(bit%8));CHECK(!inverse_check(msg));
    }
    uint32_t state=UINT32_C(0xd510ece1);
    for(unsigned sample=0;sample<1024;sample++){
        for(unsigned i=0;i<20;i++){state=state*1664525u+1013904223u;msg[i]=(uint8_t)(state>>24);}
        CHECK(!inverse_check(msg));
    }
    uint32_t address[8];
    for(uint32_t index=0;index<3584;index++){
        memset(address,0xa5,sizeof(address));set_chain_addr(address,index);
        const uint8_t *p=(const uint8_t *)address;
        for(unsigned j=0;j<32;j++)CHECK(p[j]==(j>=24&&j<28?(uint8_t)(index>>(8*(27-j))):0xa5));
    }
    memset(address,0,sizeof(address));set_chain_addr(address,UINT32_MAX);
    for(unsigned j=24;j<28;j++)CHECK(((uint8_t *)address)[j]==255);
    uint64_t tree;uint32_t leaf;
    for(unsigned bit=0;bit<64;bit++){
        memset(bytes,0,sizeof(bytes));bytes[39-bit/8]=(uint8_t)(1u<<(bit%8));
        ccalpha_parse_digest(digest,&tree,&leaf,bytes);CHECK(tree==(bit<62?(UINT64_C(1)<<bit):0)&&leaf==0);
    }
    for(unsigned value=0;value<256;value++){
        memset(bytes,0,sizeof(bytes));bytes[40]=(uint8_t)value;
        ccalpha_parse_digest(digest,&tree,&leaf,bytes);CHECK(tree==0&&leaf==(value&15));
    }
    puts("CEDRUSALPHA-160f-fixed: all13520 DP queries,1186 inverse ranks,3584 full addresses and index boundaries passed");
    return 0;
}
