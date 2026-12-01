#include "util/u256.h"
#include <string.h>
#include "wots_dp.inc"
void ccalpha_count(pqc_u256 *out,unsigned row,unsigned sum){
 pqc_u256_zero(out);
 if(row>=40 || sum>ccalpha_dp_totals[row])return;
 unsigned mirror=ccalpha_dp_totals[row]-sum;if(sum>mirror)sum=mirror;
 unsigned index=ccalpha_dp_offsets[row]+sum;
 out->limb[0]=ccalpha_dp_lo[index];out->limb[1]=ccalpha_dp_mid[index];out->limb[2]=ccalpha_dp_hi[index];
}
int ccalpha_encode(unsigned out[40],const uint8_t message[20]){
 pqc_u256 rank,count;pqc_u256_zero(&rank);unsigned result[40],remaining=337;
 for(unsigned i=0;i<20;i++)rank.limb[i/8]|=(uint64_t)message[19-i]<<(8*(i%8));
 for(unsigned row=40;row-->0;){
  unsigned width=row<35?18:17,selected=width;
  for(unsigned value=0;value<width && value<=remaining;value++){
   ccalpha_count(&count,row,remaining-value);
   if(pqc_u256_cmp(&rank,&count)<0){selected=value;break;}
   if(pqc_u256_sub_assign(&rank,&count))return -1;
  }
  if(selected==width)return -1;
  result[39-row]=selected;remaining-=selected;
 }
 if(remaining || !pqc_u256_is_zero(&rank))return -1;
 memcpy(out,result,sizeof(result));return 0;
}
