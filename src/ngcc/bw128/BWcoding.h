#ifndef BWKEM128_CODEC_H
#define BWKEM128_CODEC_H

#include <stdint.h>
#include "params.h"

#define codec_encode BWKEM128_NAMESPACE(codec_encode)
#define codec_decode BWKEM128_NAMESPACE(codec_decode)

void codec_encode(int16_t out[BWKEM128_N],
                  const uint8_t msg[BWKEM128_INDCPA_MSGBYTES]);

void codec_decode(uint8_t msg[BWKEM128_INDCPA_MSGBYTES],
                  const int16_t in[BWKEM128_N]);

#endif
