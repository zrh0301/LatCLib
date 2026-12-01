/* Independent bit-basis checks for the corrected fixed 160f profile. */
#include <stdio.h>
#include <string.h>
#include "reference/hash.h"
#include "reference/wots.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"CEDRUS encoding line %d\n",__LINE__);return 1;}}while(0)
int main(void)
{
    uint8_t buf[CC_DIGEST_BYTES],digest[SPX_FORS_MSG_BYTES],msg[SPX_N];
    uint64_t tree;uint32_t leaf;unsigned lengths[SPX_WOTS_LEN];
    memset(buf,0xff,sizeof(buf));cc_parse_digest(digest,&tree,&leaf,buf);
    CHECK(tree==(UINT64_MAX>>2)&&leaf==15);
    for(unsigned i=0;i<SPX_FORS_MSG_BYTES;i++)CHECK(digest[i]==255);
    for(unsigned bit=0;bit<64;bit++){
        memset(buf,0,sizeof(buf));buf[36-bit/8]=(uint8_t)(1u<<(bit%8));
        cc_parse_digest(digest,&tree,&leaf,buf);
        CHECK(tree==(bit<62?(UINT64_C(1)<<bit):0)&&leaf==0);
    }
    for(unsigned value=0;value<256;value++){
        memset(buf,0,sizeof(buf));buf[37]=(uint8_t)value;cc_parse_digest(digest,&tree,&leaf,buf);
        CHECK(tree==0&&leaf==(value&15));
    }
    /* A unit bit at each of 160 positions: the leading two affect only the
     * zero-bit predicate, all remaining bits affect exactly one chain digit. */
    for(unsigned bit=0;bit<160;bit++){
        memset(msg,0,sizeof(msg));msg[bit/8]=(uint8_t)(1u<<(7-bit%8));
        unsigned checksum=chain_lengths(lengths,msg),sum=0;
        CHECK(wots_zero_ok(msg)==(bit>=2));
        unsigned cursor=2;
        for(unsigned i=0;i<SPX_WOTS_LEN;i++){
            unsigned width=i<2?3:4,expected=0;
            if(bit>=cursor&&bit<cursor+width)expected=1u<<(cursor+width-1-bit);
            CHECK(lengths[i]==expected);sum+=lengths[i];cursor+=width;
        }
        CHECK(cursor==160&&checksum==584-sum);
    }
    memset(msg,0xff,sizeof(msg));CHECK(chain_lengths(lengths,msg)==0&&!wots_zero_ok(msg));
    memset(msg,0,sizeof(msg));CHECK(chain_lengths(lengths,msg)==584&&wots_zero_ok(msg));
    puts("CEDRUSC-160f-fixed: 62-bit tree, 4-bit leaf and all160 WOTS bit-basis cases passed");
    return 0;
}
