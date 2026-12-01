#include "poly/poly16.h"
#include "poly/gf2x.h"
#include "util/secure_clear.h"
/*
Copyright (c) 2026 Yu Zhang.
Organization: State Key Laboratory of Cyberspace Security Defense,Institute of Information Engineering, CAS
              School of Cyber Security, University of Chinese Academy of Sciences  
File Description: Declares the ZEN key-encapsulation mechanism layer for the optimized ZEN-128 instance.
*/
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "sample.h"
#include "ntt.h"
#include "poly.h"




int pqc_zen_pke_keygen_derand(unsigned char *pk, unsigned char *sk, const unsigned char *seed)
{
    unsigned i;
    unsigned nonce;
    int16_t f[ZEN_N], g[ZEN_N], f2[ZEN_N4];
    int16_t t0[ZEN_N], t1[ZEN_N];

    int rc=-1;
    nonce = 0;
    //generate f
    if(nonce>=256 || pqc_zen_poly_generate_f(f, seed, (uint8_t)nonce++)) goto cleanup;
    //chechk f
    for(;;)
    {
        for(i = 0; i < ZEN_N4; i++)
        {
            t0[i] = (f[i] & 1) ^ (f[i + ZEN_N4] & 1) ^ (f[i + 2*ZEN_N4] & 1) ^ (f[i + 3*ZEN_N4] & 1); //t0 = f mod (x^(n/4)+1)
        }
        if(pqc_zen_check_poly_inv_Z2(t0))
        {
        if(nonce>=256 || pqc_zen_poly_generate_f(f, seed, (uint8_t)nonce++)) goto cleanup;
            continue;
        }
        pqc_zen_poly_ntt_mq(f);
        if(pqc_zen_check_poly_inv_Zq(f))
        {
        if(nonce>=256 || pqc_zen_poly_generate_f(f, seed, (uint8_t)nonce++)) goto cleanup;
            continue;
        }

        if(pqc_zen_poly_baseinv_ntt(t1, f)) goto cleanup; //t1 = f^(-1) mod (x^n+1, q)
        if(pqc_zen_FastInversion(f2, t0)) goto cleanup; //t0 = f2
        
        break;
    }

    //generate g
    if(nonce>=256 || pqc_zen_poly_generate_g(g, seed, (uint8_t)nonce++)) goto cleanup;
    //check g
    for(;;)
    {
        pqc_zen_poly_ntt_mq(g);
        if(pqc_zen_check_poly_inv_Zq(g))
        {
        if(nonce>=256 || pqc_zen_poly_generate_g(g, seed, (uint8_t)nonce++)) goto cleanup;
            continue;
        }
        break;
    }

    pqc_zen_poly_basemul_ntt_mq(t0, g, t1);
    pqc_zen_poly_publickey_pack(pk, t0);
    pqc_zen_poly_secretkey_pack(sk, f);
    pqc_zen_poly_bit2byte_pack(sk+ZEN_F_NTT_PACK, f2, ZEN_N4);

    rc=0;
cleanup:
    pqc_secure_clear(f,sizeof(f));
    pqc_secure_clear(g,sizeof(g));
    pqc_secure_clear(f2,sizeof(f2));
    pqc_secure_clear(t0,sizeof(t0));
    pqc_secure_clear(t1,sizeof(t1));
    return rc;

}

int pqc_zen_pke_enc(const unsigned char *pk, const unsigned char *m, const unsigned char *seed, unsigned char *ct)
{
    unsigned i;
    unsigned nonce;
    int16_t h[ZEN_N], s[ZEN_N], e[ZEN_N];
    int16_t t0[ZEN_N], t1[ZEN_N];

    pqc_zen_poly_publickey_unpack(h, pk);

    int rc=-1;
    nonce = 0;
    if(nonce>=256 || pqc_zen_poly_generate_s(s, seed, (uint8_t)nonce++)) goto cleanup;
    if(nonce>=256 || pqc_zen_poly_generate_e(e, seed, (uint8_t)nonce++)) goto cleanup;

    pqc_zen_poly_byte2bit_unpack(t0, m, ZEN_N4);

    for(i = 0; i < ZEN_N4; i++)
    {
        t1[i] = t1[i + ZEN_N4] = t1[i + 2*ZEN_N4] = t1[i + 3*ZEN_N4] = t0[i] * ((ZEN_Q+1)/2);
    }

    pqc_zen_poly_ntt(s);
    pqc_zen_poly_basemul_ntt(t0, h, s);
    pqc_zen_poly_intt(t0);

    for(i = 0; i < ZEN_N; i++)
    {
        t1[i] = pqc_zen_montgomery_reduce((t0[i] + e[i] + t1[i]) * MONT);
        t1[i] += (t1[i] >> 15) & ZEN_Q;
    }

    pqc_zen_poly_compress(t1);
    pqc_zen_poly_ciphertext_pack(ct, t1);

    rc=0;
cleanup:
    pqc_secure_clear(h,sizeof(h));
    pqc_secure_clear(s,sizeof(s));
    pqc_secure_clear(e,sizeof(e));
    pqc_secure_clear(t0,sizeof(t0));
    pqc_secure_clear(t1,sizeof(t1));
    return rc;

}

int pqc_zen_pke_dec(const unsigned char *sk, const unsigned char *ct, unsigned char *m)
{
    unsigned int i, mask;
    int16_t c0, c1, c2, c3;
    int16_t f[ZEN_N], f2[ZEN_N2] = {0}, mp0[ZEN_N2], mp1[ZEN_N2];
    int16_t t0[ZEN_N], t1[ZEN_N], t2[ZEN_N2];

    int rc=-1;
    pqc_zen_poly_secretkey_unpack(f, sk); 
    pqc_zen_poly_byte2bit_unpack(f2, sk+ZEN_F_NTT_PACK, ZEN_N4);
    pqc_zen_poly_ciphertext_unpack(t0, ct);
    pqc_zen_poly_decompress(t0);

    // cf mod <q, x^n+1>
    pqc_zen_poly_ntt(t0);
    pqc_zen_poly_basemul_ntt(t1, t0, f);
    pqc_zen_poly_intt(t1);

    // (x^(n/2)+1)cf mod <q, x^n+1>
    for(i = 0; i < ZEN_N2; i++)
    {
        t0[i] = pqc_zen_montgomery_reduce((t1[i + ZEN_N2] - t1[i]) * MONT);
    }

    for(i = ZEN_N2; i < ZEN_N; i++)
    {
        t0[i] = pqc_zen_montgomery_reduce((t1[i - ZEN_N2] + t1[i]) * MONT);
    }

    // a mod <2, x^(n/2)+1>
    for(i = 0; i < ZEN_N2; i++)
    {
        t1[i] = (t0[i] & 1) ^ (t0[i + ZEN_N2] & 1);
    }

    // m_prim = af2 mod <2, x^(n/2)+1>
    memset(f2 + ZEN_N4, 0, ZEN_N4 * sizeof(int16_t));
    if(pqc_zen_mul_in_R2_256(t1, f2, mp0)) goto cleanup;

    //SimpleDecoding
    for(i = 0; i < ZEN_N4; i++)
    {
        t1[i] = (t0[i] & 1) ^ (t0[i + ZEN_N4] & 1) ^ (t0[i + 2*ZEN_N4] & 1) ^ (t0[i + 3*ZEN_N4] & 1);
    }
    
    memset(t2, 0, ZEN_N2 * sizeof(int16_t));
    for(i = 0; i < ZEN_N4; i++)
    {
        c0 = t0[i];
        c1 = t0[i + ZEN_N4];
        c2 = t0[i + 2*ZEN_N4];
        c3 = t0[i + 3*ZEN_N4];

        mask = (c0 >= 0);
        c0 = ((ZEN_Q2 - c0) & (-mask)) | ((ZEN_Q2 + c0) & (~(-mask)));
        mask = (c1 >= 0);
        c1 = ((ZEN_Q2 - c1) & (-mask)) | ((ZEN_Q2 + c1) & (~(-mask)));
        mask = (c2 >= 0);
        c2 = ((ZEN_Q2 - c2) & (-mask)) | ((ZEN_Q2 + c2) & (~(-mask)));
        mask = (c3 >= 0);
        c3 = ((ZEN_Q2 - c3) & (-mask)) | ((ZEN_Q2 + c3) & (~(-mask)));

        mask = (c0 <= c2);
        c0 = (c0 & (-mask)) | (c2 & (~(-mask)));
        mask = (c1 <= c3);
        c1 = (c1 & (-mask)) | (c3 & (~(-mask)));
        mask = (c0 <= c1);
        t2[i] = (int16_t)((t1[i]&1)&mask);
        t2[i+ZEN_N4] = (int16_t)((t1[i]&1)&(mask^1));
    }
    if(pqc_zen_mul_in_R2_256(t2, f2, t1)) goto cleanup;

    for(i = 0; i < ZEN_N4; i++)
    {
        mp1[i] = mp0[i] ^ t1[i];
    }

    pqc_zen_poly_bit2byte_pack(m, mp1, ZEN_N4);
    
    rc=0;
cleanup:
    pqc_secure_clear(f,sizeof(f));
    pqc_secure_clear(f2,sizeof(f2));
    pqc_secure_clear(mp0,sizeof(mp0));
    pqc_secure_clear(mp1,sizeof(mp1));
    pqc_secure_clear(t0,sizeof(t0));
    pqc_secure_clear(t1,sizeof(t1));
    pqc_secure_clear(t2,sizeof(t2));
    return rc;

}
