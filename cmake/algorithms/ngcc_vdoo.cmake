# ---- NGCC: VDOO (round-1 signature candidate, layered Oil-and-Vinegar) ----

if(PQC_WITH_NGCC_VDOO)
    set(pqc_vdoo_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_vdoo/reference")

    set(pqc_vdoo_namespace
        sig_keygen=pqc_ngcc_vdoo_keygen
        sig_sign=pqc_ngcc_vdoo_sign
        sig_verify=pqc_ngcc_vdoo_verify
        sig_get_pk_len_bytes=pqc_ngcc_vdoo_pk_len
        sig_get_sk_len_bytes=pqc_ngcc_vdoo_sk_len
        sig_get_sn_len_bytes=pqc_ngcc_vdoo_sig_len)
    pqc_add_variants(pqc_ngcc_vdoo
        SOURCES
            "${pqc_vdoo_ref}/SIG_AlgorithmInstance.c"
            "${pqc_vdoo_ref}/api.c"
            "${pqc_vdoo_ref}/vdoo_keypair.c"
            "${pqc_vdoo_ref}/vdoo_sign.c"
            "${pqc_vdoo_ref}/vdoo_verif.c"
            alg/ngcc_vdoo/adapter.c
        INCLUDES
            "${pqc_vdoo_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_vdoo_ref}>"
        DEFINITIONS
            ${pqc_vdoo_namespace}
            crypto_sign=pqc_vdoo_crypto_sign
            crypto_sign_keypair=pqc_vdoo_crypto_sign_keypair
            crypto_sign_open=pqc_vdoo_crypto_sign_open
        PUBLIC_DEFINITIONS VDOO_${PQC_NGCC_VDOO_PARAM}
        COMPILE_OPTIONS -Wno-unused-parameter -Wno-unused-variable
        DEPENDS pqc)
endif()
