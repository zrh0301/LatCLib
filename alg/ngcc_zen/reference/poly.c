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
#include <stdio.h>
#include <string.h>
#include "params.h"
#include "ngcc/auxfunc.h"
#include "sample.h"


int pqc_zen_check_poly_inv_Zq(int16_t *a)
{
	unsigned int i;
    int32_t flag;
    uint32_t acc = 0;
    for(i = 0; i < ZEN_N; i += 4)
	{
		flag = a[i] + a[i + 1] + a[i + 2] + a[i + 3];
		acc |= (((flag | (0u - flag)) >> 31) ^ 1u);
	}
	return (int)(acc & 1u);
}

int pqc_zen_check_poly_inv_Z2(int16_t *a)
{
	unsigned int i;
    uint32_t acc = 0;
    for(i = 0; i < ZEN_N4; i++)
    {
        acc ^= a[i];
    }
	return (int)((((acc | (0u - acc)) >> 31) ^ 1u) & 1u);
}

int pqc_zen_mul_in_R2_256(int16_t *a, int16_t *b, int16_t *res)
{
    uint64_t aa[4]={0},bb[4]={0},rr[4],scratch[16];
    for(unsigned i=0;i<256;++i){aa[i/64]|=(uint64_t)(a[i]&1)<<(i%64);bb[i/64]|=(uint64_t)(b[i]&1)<<(i%64);}
    int rc=pqc_gf2x_mul_cyclic(rr,aa,bb,256,scratch,16);
    if(!rc) for(unsigned i=0;i<256;++i)res[i]=(int16_t)((rr[i/64]>>(i%64))&1);
    pqc_secure_clear(aa,sizeof(aa));pqc_secure_clear(bb,sizeof(bb));pqc_secure_clear(rr,sizeof(rr));pqc_secure_clear(scratch,sizeof(scratch));
    return rc;
}
/* In GF(2)[x]/(x^128+1), every odd-parity f has f^128=1. */
int pqc_zen_FastInversion(int16_t *out, int16_t *f)
{
    uint64_t a[2]={0},g[2]={1,0},scratch[8];int rc=0;
    for(unsigned i=0;i<128;++i)a[i/64]|=(uint64_t)(f[i]&1)<<(i%64);
    for(unsigned e=127;e;e>>=1){
        if(pqc_gf2x_mul_cyclic(g,g,a,128,scratch,8)){rc=-1;break;}
        if(e>1&&pqc_gf2x_mul_cyclic(a,a,a,128,scratch,8)){rc=-1;break;}
    }
    if(!rc)for(unsigned i=0;i<128;++i)out[i]=(int16_t)((g[i/64]>>(i%64))&1);
    pqc_secure_clear(a,sizeof(a));pqc_secure_clear(g,sizeof(g));pqc_secure_clear(scratch,sizeof(scratch));return rc;
}
static int zen_xof(unsigned long long bits,const uint8_t seed[64],uint8_t *out,uint8_t nonce)
{
    uint8_t input[65];memcpy(input,seed,64);input[64]=nonce;
    int rc=pseudoXOF(bits,input,520,out);pqc_secure_clear(input,sizeof(input));return rc;
}
int pqc_zen_poly_generate_g(int16_t *a, const uint8_t *seed, uint8_t nonce)
{
    unsigned int i;
    uint8_t buf[ZEN_N_LEN_BYTES*5];
    int16_t t[ZEN_N*2];
    int rc=zen_xof(ZEN_N*5, seed, buf, nonce);
    if(rc) goto cleanup;
    pqc_zen_cbd1(t, buf);
    pqc_zen_tenary1_8(t+ZEN_N, buf+ZEN_N_LEN_BYTES*2);
    for(i = 0; i < ZEN_N; i++)
    {
        a[i] = t[i] + t[i+ZEN_N];
    }
cleanup:
    pqc_secure_clear(buf,sizeof(buf));
    pqc_secure_clear(t,sizeof(t));
    return rc;
}

int pqc_zen_poly_generate_f(int16_t *a, const uint8_t *seed, uint8_t nonce)
{
    uint8_t buf[ZEN_N_LEN_BYTES*2];

    int rc=zen_xof(ZEN_N*2, seed, buf, nonce);
    if(rc) goto cleanup;
    pqc_zen_cbd1(a, buf);
cleanup:
    pqc_secure_clear(buf,sizeof(buf));
    return rc;
}

int pqc_zen_poly_generate_s(int16_t *a, const uint8_t *seed, uint8_t nonce)
{
    unsigned int i;
    uint8_t buf[ZEN_N_LEN_BYTES*7];
    int16_t t[ZEN_N*2];
    int rc=zen_xof(ZEN_N*7, seed, buf, nonce);
    if(rc) goto cleanup;
    pqc_zen_cbd1(t, buf);
    pqc_zen_tenary3_32(t+ZEN_N, buf+ZEN_N_LEN_BYTES*2);
    for(i = 0; i < ZEN_N; i++)
    {
        a[i] = t[i] + t[i+ZEN_N];
    }
cleanup:
    pqc_secure_clear(buf,sizeof(buf));
    pqc_secure_clear(t,sizeof(t));
    return rc;
}

int pqc_zen_poly_generate_e(int16_t *a, const uint8_t *seed, uint8_t nonce)
{
    uint8_t buf[ZEN_N_LEN_BYTES*4];

    int rc=zen_xof(ZEN_N*4, seed, buf, nonce);
    if(rc) goto cleanup;
    pqc_zen_cbd2(a, buf);
cleanup:
    pqc_secure_clear(buf,sizeof(buf));
    return rc;
}

void pqc_zen_poly_bit2byte_pack(uint8_t *out,const int16_t *a,unsigned n){fp16_poly_encode(out,a,n,1);}
void pqc_zen_poly_byte2bit_unpack(int16_t *a,const uint8_t *in,unsigned n){fp16_poly_decode(a,in,n,1);}
void pqc_zen_poly_secretkey_pack(uint8_t *ss, const int16_t *a)
{
    unsigned int i, j, k;

    for(i = 0; i < ZEN_N; i += 32)
    {
        const int16_t *src = a + i;
        uint8_t *dst = ss + (i / 32) * 40;

        for(k = 0; k < 10; k++)
        {
            uint32_t w = 0;

            for(j = 0; j < 32; j++)
            {
                w |= (uint32_t)((((uint16_t)src[j] >> k) & 1u) << j);
            }

            dst[4 * k + 0] = (uint8_t)(w);
            dst[4 * k + 1] = (uint8_t)(w >> 8);
            dst[4 * k + 2] = (uint8_t)(w >> 16);
            dst[4 * k + 3] = (uint8_t)(w >> 24);
        }
    }
}

void pqc_zen_poly_secretkey_unpack(int16_t *a, const uint8_t *ss)
{
    unsigned int i, j, k;

    for(i = 0; i < ZEN_N; i += 32)
    {
        int16_t *dst = a + i;
        const uint8_t *src = ss + (i / 32) * 40;

        for(j = 0; j < 32; j++)
        {
            dst[j] = 0;
        }

        for(k = 0; k < 10; k++)
        {
            uint32_t w;

            w  = (uint32_t)src[4 * k + 0];
            w |= (uint32_t)src[4 * k + 1] << 8;
            w |= (uint32_t)src[4 * k + 2] << 16;
            w |= (uint32_t)src[4 * k + 3] << 24;

            for(j = 0; j < 32; j++)
            {
                dst[j] |= (int16_t)(((w >> j) & 1u) << k);
            }
        }
    }
}

static const uint64_t pack_table[] = 
{
    1, 769, 591361, 454756609, 349707832321
};


void pqc_zen_poly_publickey_pack(uint8_t *pa, const int16_t *a)
{
    int i, idx;
    uint64_t tmp[103] = {0};
    uint64_t res[77]  = {0};

    idx = 0;
    for(i = 0; i < ZEN_N - 2; i += 5)
    {
        tmp[idx] =
              (uint64_t)(uint16_t)a[i]
            + (uint64_t)(uint16_t)a[i + 1] * pack_table[1]
            + (uint64_t)(uint16_t)a[i + 2] * pack_table[2]
            + (uint64_t)(uint16_t)a[i + 3] * pack_table[3]
            + (uint64_t)(uint16_t)a[i + 4] * pack_table[4];
        idx++;
    }

    tmp[102] =
          (uint64_t)(uint16_t)a[ZEN_N - 2]
        + (uint64_t)(uint16_t)a[ZEN_N - 1] * pack_table[1];

    idx = 0;
    for(i = 0; i < 100; i += 4)
    {
        uint64_t x0 = tmp[i];
        uint64_t x1 = tmp[i + 1];
        uint64_t x2 = tmp[i + 2];
        uint64_t x3 = tmp[i + 3];

        res[idx++] = x0 | ((x3 & 0xFFFFULL) << 48);
        res[idx++] = x1 | (((x3 >> 16) & 0xFFFFULL) << 48);
        res[idx++] = x2 | (((x3 >> 32) & 0xFFFFULL) << 48);
    }

    res[idx++] = tmp[100] | ((tmp[102] & 0xFFFFULL) << 48);
    res[idx++] = tmp[101] | (((tmp[102] >> 16) & 0xFULL) << 48);

    for(unsigned j=0;j<ZEN_INDCPA_PUBLICKEY_LEN_BYTES;++j)pa[j]=(uint8_t)(res[j/8]>>(8*(j%8)));
}

void pqc_zen_poly_publickey_unpack(int16_t *a, const uint8_t *pa)
{
    int i, idx;
    uint64_t res[77]  = {0};
    uint64_t tmp[103] = {0};
    const uint64_t MASK48   = 0x0000FFFFFFFFFFFFULL;
    const uint64_t DIV769_M = 374811932576999ULL;

    for(unsigned j=0;j<ZEN_INDCPA_PUBLICKEY_LEN_BYTES;++j)res[j/8]|=(uint64_t)pa[j]<<(8*(j%8));

    idx = 76;

    tmp[101] = res[idx] & MASK48;
    tmp[102] = ((res[idx--] >> 48) & 0xFULL) << 16;

    tmp[100] = res[idx] & MASK48;
    tmp[102] |= ((res[idx--] >> 48) & 0xFFFFULL);

    for(i = 99; i > 0; i -= 4)
    {
        tmp[i - 1] = res[idx] & MASK48;
        tmp[i]     = ((res[idx--] >> 48) & 0xFFFFULL) << 32;

        tmp[i - 2] = res[idx] & MASK48;
        tmp[i]    |= ((res[idx--] >> 48) & 0xFFFFULL) << 16;

        tmp[i - 3] = res[idx] & MASK48;
        tmp[i]    |= ((res[idx--] >> 48) & 0xFFFFULL);
    }

    for(i = 0; i < 2; i++)
    {
        uint64_t x = tmp[102];
        uint64_t q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        uint64_t r = x - q * 769ULL;

        a[ZEN_N - 2 + i] = (int16_t)r;
        tmp[102] = q;
    }

    idx = 0;
    for(i = 0; i < ZEN_N - 2; i += 5)
    {
        uint64_t x, q, r;

        x = tmp[idx];

        q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        r = x - q * 769ULL;
        a[i] = (int16_t)r;
        x = q;

        q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        r = x - q * 769ULL;
        a[i + 1] = (int16_t)r;
        x = q;

        q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        r = x - q * 769ULL;
        a[i + 2] = (int16_t)r;
        x = q;

        q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        r = x - q * 769ULL;
        a[i + 3] = (int16_t)r;
        x = q;

        q = (uint64_t)(((__uint128_t)x * DIV769_M) >> 58);
        r = x - q * 769ULL;
        a[i + 4] = (int16_t)r;

        idx++;
    }
}

void pqc_zen_poly_ciphertext_pack(uint8_t *pa, const int16_t *a)
{
    unsigned int i;

    for(i = 0; i < ZEN_N; i++)
    {
        pa[i] = (uint8_t)(a[i] & 0xFF);
    }
}

void pqc_zen_poly_ciphertext_unpack(int16_t *a, const uint8_t *pa)
{
    unsigned int i;

    for(i = 0; i < ZEN_N; i++)
    {
        a[i] = (int16_t)pa[i];
    }
}

void pqc_zen_poly_compress(int16_t *a)
{
    unsigned int i;
    uint32_t d;
    for(i = 0; i < ZEN_N; i++)
    {
        // a[i] = ((((uint32_t)a[i] << 8) + ZEN_Q/2) / ZEN_Q) & 255;
        d = a[i] << 8;
        d += 384;
        d *= 10908;
        d >>= 23;
        a[i] = d & 255;
    }
}

void pqc_zen_poly_decompress(int16_t *a)
{
    unsigned int i;
    for(i = 0; i < ZEN_N; i++)
    {
        a[i] = ((((uint32_t)a[i] * ZEN_Q) + 128) >> 8);
    }
}
