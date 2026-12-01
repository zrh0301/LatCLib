#include "poly/poly16.h"
#include "poly/gf2x.h"
#include "util/secure_clear.h"
/*
Copyright (c) 2026 Yu Zhang.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences  
File Description: Declares the ZEN key-encapsulation mechanism layer for the optimized ZEN-128 instance.
*/
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "params.h"
#include "poly.h"

void pqc_zen_cbd1(int16_t *r,const uint8_t *b){fp16_poly_cbd(r,ZEN_N,b,1);}
void pqc_zen_cbd2(int16_t *r,const uint8_t *b){fp16_poly_cbd(r,ZEN_N,b,2);}
void pqc_zen_tenary1_8(int16_t *r, const uint8_t *buf)
{
    unsigned int i;
    int16_t t[ZEN_N * 3];

    pqc_zen_poly_byte2bit_unpack(t, buf, ZEN_N * 3);

    for(i = 0; i < ZEN_N; i++)
    {
        r[i] = (t[i] - t[i + ZEN_N]) * t[i + 2 * ZEN_N];
    }
    pqc_secure_clear(t,sizeof(t));
}

void pqc_zen_tenary3_32(int16_t *r, const uint8_t *buf)
{
    unsigned int i;
    int16_t t[ZEN_N * 5];

    pqc_zen_poly_byte2bit_unpack(t, buf, ZEN_N * 5);

    for(i = 0; i < ZEN_N; i++)
    {
        r[i] = ((t[i] & t[i + ZEN_N]) - (t[i + 2 * ZEN_N] & t[i + 3 * ZEN_N])) * t[i + 4 * ZEN_N];
    }
    pqc_secure_clear(t,sizeof(t));
}
