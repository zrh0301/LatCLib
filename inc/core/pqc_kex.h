#ifndef PQC_KEX_H
#define PQC_KEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { PQC_KEX_INITIATOR = 0, PQC_KEX_RESPONDER = 1 } pqc_kex_role;
enum { PQC_KEX_ERROR = -1, PQC_KEX_MORE = 0, PQC_KEX_DONE = 1 };

/* Authenticated, interactive key exchange. This is separate from the KEM API.
 *
 * Keys and identities have exact descriptor lengths. Explicit capacity
 * arguments allow an output buffer to be larger than its required size.
 * Buffers, including length pointers, must be disjoint. Caller-owned session
 * storage needs session_bytes bytes, with no alignment requirement. Its bytes
 * are private, non-serializable, and must not be copied, rolled back or reused.
 * Do not access a session concurrently. Call session_clear when abandoning it.
 *
 * session_init copies the key material and ordered identities (initiator then
 * responder), when the profile provides identity bytes. The application must
 * authenticate the association between each identity and its public key.
 * When identity_bytes is nonzero, the two identity values must differ. A raw
 * public key alone is not a certificate. session_init and keypair return 0 on
 * success, -1 on failure. The public descriptor uses system randomness.
 *
 * step consumes the next received message. The initiator's first step has
 * NULL/0 input. Each step returns MORE, DONE, or ERROR; writes actual output
 * and key lengths (zero when absent); and commits data outputs only on success.
 * A DONE step may also emit the last protocol message. DONE and ERROR erase
 * the session, so another call requires session_init. Invalid capacity never
 * permits reading or clearing beyond the supplied session buffer.
 *
 * DONE means local derivation completed, not explicit peer key confirmation.
 * In particular, an implicit-rejection scheme may return DONE with a different
 * key after a modified, correctly sized transcript. Applications requiring
 * confirmation must provide it at their protocol layer.
 */
typedef struct pqc_kex {
    const char *name;
    size_t public_key_bytes, secret_key_bytes, shared_secret_bytes;
    size_t identity_bytes, session_bytes;
    unsigned pass_count;
    size_t message_bytes[4];
    int (*keypair)(uint8_t *pk, size_t pk_capacity,
                   uint8_t *sk, size_t sk_capacity);
    int (*session_init)(void *session, size_t session_capacity, pqc_kex_role role,
                        const uint8_t *own_sk, size_t own_sk_bytes,
                        const uint8_t *peer_pk, size_t peer_pk_bytes,
                        const uint8_t *initiator_id, size_t initiator_id_bytes,
                        const uint8_t *responder_id, size_t responder_id_bytes);
    int (*step)(void *session, size_t session_capacity,
                const uint8_t *input, size_t input_bytes,
                uint8_t *output, size_t output_capacity, size_t *output_bytes,
                uint8_t *key, size_t key_capacity, size_t *key_bytes);
    void (*session_clear)(void *session, size_t session_capacity);
} pqc_kex;

const pqc_kex *pqc_ngcc_nev_ake_algorithm(void);

/* TriQ-128 preserves the submitted fixed role labels: identity_bytes is 4,
 * initiator_id must be "ID_A" and responder_id must be "ID_B". These labels
 * are not application identity names. The application authenticates the
 * real identity-to-public-key association; no arbitrary-name binding or
 * security against malicious duplicate-key registration is claimed. */
const pqc_kex *pqc_ngcc_triq_kex_algorithm(void);

/* Corrected CreTAKE-K2K-PLAC512Star has no identity-name bytes in its original
 * transcript: identity_bytes is0 and both identity arguments must be NULL/0.
 * The application authenticates the static public keys and their owners.
 * No arbitrary-name KDF binding or malicious duplicate-key registration
 * security is added. This fixed profile is not original-wrapper compatible. */
const pqc_kex *pqc_ngcc_cretake_algorithm(void);

#ifdef __cplusplus
}
#endif
#endif
