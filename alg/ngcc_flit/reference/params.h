#ifndef PQC_FLIT_PARAMS_H
#define PQC_FLIT_PARAMS_H
#if defined(PQC_NGCC_FLIT_PARAM) && PQC_NGCC_FLIT_PARAM != 128
#error "Only the reviewed FLIT128 SM3 reference profile is integrated"
#endif
#define KEM_NAMESPACE(s) pqc_flit_##s
#define N 512
#define Q 769
#define HALF_Q 385
#define KEM_MSGBYTES 32
#endif
