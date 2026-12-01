#ifndef PQC_POST_KEX_H
#define PQC_POST_KEX_H
#include "core/pqc_kex.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Authenticated exchange with a post-specified peer. This additive interface
 * does not change pqc_kex. The peer identity is learned from protocol messages,
 * then authenticated by verify_identity(id, recovered_pk, ctx). That callback
 * must return exactly1 to accept the certified binding; any other value rejects.
 * The callback/context must remain alive until the session terminates, must not
 * reenter/access this session and must be synchronized when shared by sessions.
 *
 * AFS's original model generates independent static keys and excludes malicious
 * duplicate-key certification. Its protocol does NOT bind arbitrary names into
 * the KDF. The callback must enforce the model's certification policy; this API
 * does not repair unknown-key-share in a CA accepting copied keys under aliases.
 * It also does not claim resistance to exposure of in-session encapsulated keys.
 *
 * Keys/own identity have exact descriptor lengths. Capacities may be larger.
 * Session, key, identity, input/output buffers and all length pointers must be
 * mutually disjoint. Caller-owned session bytes
 * have no alignment requirement, are private, must not be copied/rolled back,
 * and must never be accessed concurrently. init clears previous state and
 * keypair/init return0 on success,-1 on error. Public operations use system RNG.
 *
 * The initiator starts with NULL/0 input. step returns MORE, DONE, or ERROR.
 * Actual output/key/peer-ID lengths are always reset to0 first. Data outputs
 * are committed only on success. DONE emits key+authenticated peer ID and may
 * also emit the final message; it is not a promise that the peer received that
 * message. DONE/ERROR erase state, including copied credentials and callback.
 * The application applies its authorization policy to the returned peer ID.
 * session_clear clears at most the supplied capacity, including on invalid size.
 */
typedef int (*pqc_kex_verify_identity)(void *ctx,const uint8_t *id,size_t id_bytes,
                                     const uint8_t *pk,size_t pk_bytes);
typedef struct pqc_post_kex {
    const char *name;
    size_t public_key_bytes,secret_key_bytes,shared_secret_bytes;
    size_t identity_bytes,session_bytes;
    unsigned pass_count;
    size_t message_bytes[4];
    int (*keypair)(uint8_t *pk,size_t pk_capacity,uint8_t *sk,size_t sk_capacity);
    int (*session_init)(void *session,size_t capacity,pqc_kex_role role,
                        const uint8_t *own_sk,size_t own_sk_bytes,
                        const uint8_t *own_id,size_t own_id_bytes,
                        pqc_kex_verify_identity verify_identity,void *verify_ctx);
    int (*step)(void *session,size_t capacity,const uint8_t *input,size_t input_bytes,
                uint8_t *output,size_t output_capacity,size_t *output_bytes,
                uint8_t *key,size_t key_capacity,size_t *key_bytes,
                uint8_t *peer_id,size_t peer_id_capacity,size_t *peer_id_bytes);
    void (*session_clear)(void *session,size_t capacity);
} pqc_post_kex;
const pqc_post_kex *pqc_ngcc_afs_kex_algorithm(void);
#ifdef __cplusplus
}
#endif
#endif
