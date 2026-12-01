#include "fq_arith.h"
#include "gf/fp127.h"
fq_t fq_add(fq_t a,fq_t b){return pqc_fp127_add(a,b);}
fq_t fq_sub(fq_t a,fq_t b){return pqc_fp127_sub(a,b);}
fq_t fq_mul(fq_t a,fq_t b){return pqc_fp127_mul(a,b);}
fq_t fq_neg(fq_t a){return pqc_fp127_neg(a);}
void fq_vec_add(fq_t *out,const fq_t *a,const fq_t *b,size_t n){for(size_t i=0;i<n;i++)out[i]=pqc_fp127_add(a[i],b[i]);}
void fq_vec_sub(fq_t *out,const fq_t *a,const fq_t *b,size_t n){for(size_t i=0;i<n;i++)out[i]=pqc_fp127_sub(a[i],b[i]);}
fq_t fq_vec_inner(const fq_t *a,const fq_t *b,size_t n){return pqc_fp127_inner(a,b,n);}
void fq_mat_vec_mul(fq_t *out,const fq_t *m,const fq_t *v,size_t rows,size_t cols){pqc_fp127_matvec(out,m,v,rows,cols);}
