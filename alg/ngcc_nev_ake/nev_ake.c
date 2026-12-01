#include "internal.h"
#include "reference/math.h"
#include "util/ct.h"
#include <string.h>

typedef struct {
    uint32_t magic;
    uint8_t role, stage, reserved[2];
    uint8_t own_sk[1360], peer_pk[672], idi[16], idj[16], ephemeral[2032];
} nev_session;

#define NEV_SESSION_MAGIC UINT32_C(0x4e455631)

static void session_clear(void *session, size_t capacity)
{
    if (session) pqc_secure_clear(session, capacity < sizeof(nev_session)
                                   ? capacity : sizeof(nev_session));
}

static int session_init(void *session, size_t capacity, pqc_kex_role role,
                         const uint8_t *own_sk, size_t own_sk_bytes,
                         const uint8_t *peer_pk, size_t peer_pk_bytes,
                         const uint8_t *idi, size_t idi_bytes,
                         const uint8_t *idj, size_t idj_bytes)
{
    nev_session local;
    int rc = -1;
    memset(&local, 0, sizeof(local));
    session_clear(session, capacity);
    if (!session || capacity < sizeof(local) || !own_sk || !peer_pk || !idi || !idj ||
        own_sk_bytes != 1360 || peer_pk_bytes != 672 || idi_bytes != 16 || idj_bytes != 16 ||
        (role != PQC_KEX_INITIATOR && role != PQC_KEX_RESPONDER) ||
        pqc_ct_equal(idi, idj, 16)) goto cleanup;
    if (!pqc_nev_poly_canonical(own_sk) || !pqc_nev_poly_canonical(own_sk+672) ||
        !pqc_nev_poly_canonical(peer_pk)) goto cleanup;
    local.magic = NEV_SESSION_MAGIC;
    local.role = (uint8_t)role;
    memcpy(local.own_sk, own_sk, 1360); memcpy(local.peer_pk, peer_pk, 672);
    memcpy(local.idi, idi, 16); memcpy(local.idj, idj, 16);
    memcpy(session, &local, sizeof(local));
    rc = 0;
cleanup:
    pqc_secure_clear(&local, sizeof(local));
    return rc;
}

int pqc_nev_step_with_rng(void *session, size_t capacity,
                         const uint8_t *input, size_t input_bytes,
                         uint8_t *output, size_t output_capacity, size_t *output_bytes,
                         uint8_t *key, size_t key_capacity, size_t *key_bytes,
                         pqc_rng_func callback, void *ctx)
{
    nev_session local;
    pqc_ngcc_rng rng;
    uint8_t message[1344], secret[16];
    int status = PQC_KEX_ERROR;
    size_t produced = 0, keylen = 0;
    memset(&local, 0, sizeof(local)); memset(&rng, 0, sizeof(rng));
    if (output_bytes) *output_bytes = 0;
    if (key_bytes) *key_bytes = 0;
    if (!session || capacity < sizeof(local) || !output_bytes || !key_bytes)
        goto cleanup;
    memcpy(&local, session, sizeof(local));
    if (local.magic != NEV_SESSION_MAGIC || local.role > PQC_KEX_RESPONDER ||
        local.reserved[0] || local.reserved[1]) goto cleanup;

    if (local.role == PQC_KEX_INITIATOR && local.stage == 0) {
        if (input != NULL || input_bytes != 0 || !output || output_capacity < 1344)
            goto cleanup;
        if (pqc_ngcc_rng_init(&rng, callback, ctx) ||
            pqc_nev_pass1(message, local.ephemeral, local.peer_pk, &rng)) goto cleanup;
        local.stage = 1;
        produced = 1344;
        status = PQC_KEX_MORE;
    } else if (local.role == PQC_KEX_RESPONDER && local.stage == 0) {
        if (!input || input_bytes != 1344 || !output || output_capacity < 1344 ||
            !key || key_capacity < 16 || !pqc_nev_poly_canonical(input+672)) goto cleanup;
        if (pqc_ngcc_rng_init(&rng, callback, ctx) ||
            pqc_nev_pass2(message, secret, local.own_sk, local.peer_pk, input,
                          local.idi, local.idj, &rng)) goto cleanup;
        produced = 1344; keylen = 16;
        status = PQC_KEX_DONE;
    } else if (local.role == PQC_KEX_INITIATOR && local.stage == 1) {
        if (!input || input_bytes != 1344 || !key || key_capacity < 16) goto cleanup;
        if (pqc_nev_finish(secret, local.own_sk, local.ephemeral, input,
                           local.idi, local.idj)) goto cleanup;
        keylen = 16;
        status = PQC_KEX_DONE;
    }
    if (status >= 0) {
        if (produced) memcpy(output, message, produced);
        if (keylen) memcpy(key, secret, keylen);
        *output_bytes = produced; *key_bytes = keylen;
    }
cleanup:
    if (status == PQC_KEX_MORE) memcpy(session, &local, sizeof(local));
    else session_clear(session, capacity);
    pqc_secure_clear(&local, sizeof(local));
    pqc_ngcc_rng_clear(&rng);
    pqc_secure_clear(message, sizeof(message)); pqc_secure_clear(secret, sizeof(secret));
    return status;
}

static int keypair(uint8_t *pk, size_t pkcap, uint8_t *sk, size_t skcap)
{ return pqc_nev_keypair_with_rng(pk, pkcap, sk, skcap, NULL, NULL); }

static int step(void *session, size_t capacity, const uint8_t *input, size_t input_bytes,
                 uint8_t *output, size_t output_capacity, size_t *output_bytes,
                 uint8_t *key, size_t key_capacity, size_t *key_bytes)
{
    return pqc_nev_step_with_rng(session, capacity, input, input_bytes,
                                output, output_capacity, output_bytes,
                                key, key_capacity, key_bytes, NULL, NULL);
}

const pqc_kex *pqc_ngcc_nev_ake_algorithm(void)
{
    static const pqc_kex descriptor = {
        "NEV-AKE-R1-ICCS", 672, 1360, 16, 16, sizeof(nev_session), 2,
        {1344, 1344, 0, 0}, keypair, session_init, step, session_clear
    };
    return &descriptor;
}
