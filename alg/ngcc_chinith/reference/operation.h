#ifndef LATCLIB_CHINITH_OPERATION_H
#define LATCLIB_CHINITH_OPERATION_H

/* One public operation owns its error state; no global or thread-local state. */
typedef struct { int failed; } chinith_operation;

#endif
