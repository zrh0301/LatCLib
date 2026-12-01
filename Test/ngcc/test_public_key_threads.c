/* Simultaneous public operations must not share a DRNG or scratch workspace. */
#include "core/pqc_conf.h"
#include "core/pqc_signature.h"
#include "core/pqc_kem.h"
#include "util/secure_clear.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

typedef struct {
    const pqc_signature *sig;
    const pqc_kem *kem;
    unsigned id;
    int failed;
    int explicit_rejection;
} job;

static void run(job *j)
{
    const size_t pkbytes = j->sig ? j->sig->public_key_bytes : j->kem->public_key_bytes;
    const size_t skbytes = j->sig ? j->sig->secret_key_bytes : j->kem->secret_key_bytes;
    const size_t wirebytes = j->sig ? j->sig->signature_bytes + 32 : j->kem->ciphertext_bytes;
    const size_t outbytes = j->sig ? wirebytes : j->kem->shared_secret_bytes;
    uint8_t message[32];
    memset(message, (int)j->id, sizeof(message));
    uint8_t *pk = malloc(pkbytes), *sk = malloc(skbytes), *wire = malloc(wirebytes);
    uint8_t *expected = malloc(outbytes), *out = malloc(outbytes);
    j->failed = 1;
    if (!pk || !sk || !wire || !expected || !out)
        goto done;
    for (unsigned iteration = 0; iteration < 4; ++iteration) {
        if (j->sig) {
            size_t length = 0, opened = 0;
            message[0] = (uint8_t)iteration;
            if (j->sig->keypair(pk, sk) ||
                j->sig->sign(wire, &length, message, sizeof(message), sk) ||
                j->sig->open(out, &opened, wire, length, pk) ||
                opened != sizeof(message) || memcmp(message, out, sizeof(message)))
                goto done;
            wire[0] ^= 1;
            if (j->sig->open(out, &opened, wire, length, pk) == 0)
                goto done;
        } else {
            if (j->kem->keypair(pk, sk) || j->kem->encaps(wire, expected, pk) ||
                j->kem->decaps(out, wire, sk) || memcmp(expected, out, outbytes))
                goto done;
            wire[wirebytes - 1] ^= 1;
            int status = j->kem->decaps(out, wire, sk);
            if (j->explicit_rejection ? status == 0 :
                status != 0 || memcmp(expected, out, outbytes) == 0)
                goto done;
        }
    }
    j->failed = 0;
done:
    if (sk) pqc_secure_clear(sk, skbytes);
    free(pk); free(sk); free(wire); free(expected); free(out);
}

#ifdef _WIN32
static DWORD WINAPI worker(LPVOID arg) { run((job *)arg); return 0; }
#else
static void *worker(void *arg) { run((job *)arg); return NULL; }
#endif

int main(void)
{
    enum { worker_count = 2 * (PQC_CONF_WITH_NGCC_OCTARINE +
                              PQC_CONF_WITH_NGCC_BWKEM +
                              PQC_CONF_WITH_NGCC_FROST +
                              PQC_CONF_WITH_NGCC_PHOENIX +
                              PQC_CONF_WITH_NGCC_NTRE +
                              PQC_CONF_WITH_NGCC_SCLOUD +
                              PQC_CONF_WITH_NGCC_DTRULIGHT +
                              PQC_CONF_WITH_NGCC_MITO +
                              PQC_CONF_WITH_NGCC_FLIT + PQC_CONF_WITH_NGCC_ZEN + PQC_CONF_WITH_NGCC_COMPASS + PQC_CONF_WITH_NGCC_QINGLUAN + PQC_CONF_WITH_NGCC_LORE + PQC_CONF_WITH_NGCC_NEV + PQC_CONF_WITH_NGCC_COMPASS_SIG + PQC_CONF_WITH_NGCC_CTL + PQC_CONF_WITH_NGCC_CEDRUS_C + PQC_CONF_WITH_NGCC_VIPER + PQC_CONF_WITH_NGCC_CEDRUS_ALPHA + PQC_CONF_WITH_NGCC_RUDRAKSH + PQC_CONF_WITH_NGCC_HARE + PQC_CONF_WITH_NGCC_CHINITH + PQC_CONF_WITH_NGCC_TRIQ_KEM + PQC_CONF_WITH_NGCC_QUBE + PQC_CONF_WITH_NGCC_SCABBARD + PQC_CONF_WITH_NGCC_OAEP + PQC_CONF_WITH_NGCC_GALAS + PQC_CONF_WITH_NGCC_DKEM + PQC_CONF_WITH_NGCC_WEAVER + PQC_CONF_WITH_NGCC_GREATWALL + PQC_CONF_WITH_NGCC_POLARLAC) };
    job jobs[worker_count];
    size_t count = 0, started = 0;
    int failed = 0;
#if PQC_CONF_WITH_NGCC_OCTARINE
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){pqc_ngcc_octarine_algorithm(), NULL, i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_BWKEM
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_bwkem_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_FROST
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_frost_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_PHOENIX
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){pqc_ngcc_phoenix_algorithm(), NULL, i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_NTRE
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_ntre_algorithm(), i, 1, 1};
#endif
#if PQC_CONF_WITH_NGCC_SCLOUD
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_scloud_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_DTRULIGHT
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_dtrulight_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_MITO
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_mito_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_FLIT
    for (unsigned i = 0; i < 2; ++i)
        jobs[count++] = (job){NULL, pqc_ngcc_flit_algorithm(), i, 1, 0};
#endif
#if PQC_CONF_WITH_NGCC_ZEN
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_zen_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_COMPASS
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_compass_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_QINGLUAN
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_qingluan_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_LORE
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_lore_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_NEV
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_nev_algorithm(),i,1,1};
#endif
#if PQC_CONF_WITH_NGCC_COMPASS_SIG
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_compass_sig_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_CTL
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_ctl_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_CEDRUS_C
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_cedrus_c_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_VIPER
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_viper_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_CEDRUS_ALPHA
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_cedrus_alpha_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_RUDRAKSH
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_rudraksh_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_HARE
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_hare_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_CHINITH
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_chinith_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_TRIQ_KEM
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_triq_kem_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_QUBE
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_qube_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_SCABBARD
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_scabbard_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_OAEP
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_oaep_algorithm(),i,1,1};
#endif
#if PQC_CONF_WITH_NGCC_GALAS
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_galas_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_DKEM
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_dkem_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_WEAVER
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_weaver_algorithm(),i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_GREATWALL
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){pqc_ngcc_greatwall_algorithm(), NULL,i,1,0};
#endif
#if PQC_CONF_WITH_NGCC_POLARLAC
    for (unsigned i=0;i<2;++i) jobs[count++]=(job){NULL, pqc_ngcc_polarlac_algorithm(),i,1,0};
#endif
#ifdef _WIN32
    HANDLE threads[worker_count];
    for (; started < count; ++started) {
        threads[started] = CreateThread(NULL, 0, worker, &jobs[started], 0, NULL);
        if (threads[started] == NULL) { failed = 1; break; }
    }
    for (size_t i = 0; i < started; ++i) {
        failed |= WaitForSingleObject(threads[i], INFINITE) != WAIT_OBJECT_0;
        failed |= CloseHandle(threads[i]) == 0;
    }
#else
    pthread_t threads[worker_count];
    for (; started < count; ++started)
        if (pthread_create(&threads[started], NULL, worker, &jobs[started])) {
            failed = 1; break;
        }
    for (size_t i = 0; i < started; ++i)
        failed |= pthread_join(threads[i], NULL) != 0;
#endif
    for (size_t i = 0; i < started; ++i) {
        if (jobs[i].failed)
            fprintf(stderr, "concurrent operation failed: %s\n",
                    jobs[i].sig ? jobs[i].sig->name : jobs[i].kem->name);
        failed |= jobs[i].failed;
    }
    if (!failed) printf("PASS: %zu concurrent public-key workers\n", count);
    return failed ? 1 : 0;
}
