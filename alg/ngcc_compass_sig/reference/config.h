#ifndef PQC_COMPASS_SIG_CONFIG_H
#define PQC_COMPASS_SIG_CONFIG_H
#ifndef COMPASS_SIG_MODE
#define COMPASS_SIG_MODE 128
#endif
#if COMPASS_SIG_MODE != 128
#error Only the reviewed COMPASS-SIG-128 parameter set is supported
#endif
#define CRYPTO_ALGNAME "COMPASS-SIG-128"
#define COMPASS_SIG_NAMESPACETOP pqc_ngcc_compass_sig_signed_message
#define COMPASS_SIG_NAMESPACE(s) pqc_ngcc_compass_sig_ref_##s
#endif
