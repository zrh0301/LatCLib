#ifndef QINGLUAN_API_H
#define QINGLUAN_API_H
#include "params.h"
#include "operation.h"
int crypto_sign_keypair(unsigned char *pk,unsigned char *sk,ql_operation *op);
int crypto_sign_signature(unsigned char *sig,size_t *siglen,const unsigned char *m,size_t mlen,const unsigned char *sk,ql_operation *op);
int crypto_sign_verify(const unsigned char *sig,size_t siglen,const unsigned char *m,size_t mlen,const unsigned char *pk,ql_operation *op);
#endif
