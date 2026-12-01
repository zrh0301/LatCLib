#ifndef PQC_REED_MULLER_H
#define PQC_REED_MULLER_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* RM(1,7), one byte per symbol. Each symbol occupies repetitions consecutive
 * 128-bit blocks, each represented by two little-significance-first uint64
 * words. Repetitions must be 1..255. Decoder ties select the lowest position,
 * with bit7 determined by the sign of that peak, matching the NGCC HQC/QUBE
 * convention. All loops depend on public symbols/repetitions, not the data.
 * Input/output must not overlap. Zero symbols permits NULL pointers.
 * Return 0 on success, -1 for invalid arguments/size; rejected calls do not
 * modify output. Caller owns arrays of symbols bytes or 2*symbols*repetitions
 * words respectively. Internal decoder temporaries are cleared. */
int pqc_reed_muller_encode(uint64_t *out,const uint8_t *message,size_t symbols,unsigned repetitions);
int pqc_reed_muller_decode(uint8_t *message,const uint64_t *in,size_t symbols,unsigned repetitions);
#ifdef __cplusplus
}
#endif
#endif
