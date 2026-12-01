#ifndef PQC_GALAS_OPERATION_H
#define PQC_GALAS_OPERATION_H
/* Invocation-local error latch. No thread-local or global error state. */
typedef struct { int failed; } galas_operation;
#endif
