#include "gf/fp127.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"fp127 line %d\n",__LINE__);return 1;}}while(0)
int main(void){
 for(unsigned a=0;a<127;a++){CHECK(pqc_fp127_neg(a)==(127-a)%127);for(unsigned b=0;b<127;b++){CHECK(pqc_fp127_add(a,b)==(a+b)%127);CHECK(pqc_fp127_sub(a,b)==(a+127-b)%127);CHECK(pqc_fp127_mul(a,b)==a*b%127);}}
 uint8_t a[1025],b[1025],matrix[7*257],out[7];
 for(unsigned i=0;i<1025;i++){a[i]=(uint8_t)(i%127);b[i]=(uint8_t)((i*53+17)%127);}
 CHECK(pqc_fp127_inner(NULL,NULL,0)==0);
 for(unsigned n=1;n<=1025;n++){unsigned sum=0;for(unsigned i=0;i<n;i++)sum=(sum+(unsigned)a[i]*b[i])%127;CHECK(pqc_fp127_inner(a,b,n)==sum);}
 for(unsigned i=0;i<sizeof(matrix);i++)matrix[i]=(uint8_t)((i*71+3)%127);
 pqc_fp127_matvec(out,matrix,b,7,257);for(unsigned row=0;row<7;row++){unsigned sum=0;for(unsigned j=0;j<257;j++)sum=(sum+(unsigned)matrix[row*257+j]*b[j])%127;CHECK(out[row]==sum);}
 pqc_fp127_matvec(out,NULL,NULL,7,0);for(unsigned i=0;i<7;i++)CHECK(out[i]==0);
 puts("fp127 exhaustive scalar domain, 1025 inner lengths and independent matrix oracle passed");return 0;}
