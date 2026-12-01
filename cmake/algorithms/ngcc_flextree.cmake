# ---- NGCC: FlexTree (round-1 signature candidate, PORS+FP and WOTS) ----

if(PQC_WITH_NGCC_FLEXTREE)
    set(pqc_flextree_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_flextree/reference")

    set(pqc_flextree_definitions
        crypto_sign=pqc_flextree_crypto_sign
        crypto_sign_keypair=pqc_flextree_crypto_sign_keypair
        crypto_sign_open=pqc_flextree_crypto_sign_open
        drng_algorithm=pqc_ngcc_flextree_drng
        sig_keygen=pqc_ngcc_flextree_keygen
        sig_sign=pqc_ngcc_flextree_sign
        sig_verify=pqc_ngcc_flextree_verify
        sig_get_pk_len_bytes=pqc_ngcc_flextree_pk_len
        sig_get_sk_len_bytes=pqc_ngcc_flextree_sk_len
        sig_get_sn_len_bytes=pqc_ngcc_flextree_sig_len)
    if(PQC_NGCC_FLEXTREE_STRICT)
        list(APPEND pqc_flextree_definitions PQC_NGCC_FLEXTREE_STRICT)
    endif()

    pqc_add_variants(pqc_ngcc_flextree
        SOURCES
            "${pqc_flextree_ref}/address.c"
            "${pqc_flextree_ref}/hash.c"
            "${pqc_flextree_ref}/merkle.c"
            "${pqc_flextree_ref}/pors_fp.c"
            "${pqc_flextree_ref}/sign.c"
            "${pqc_flextree_ref}/wots.c"
            alg/ngcc_flextree/adapter.c
        INCLUDES
            "${pqc_flextree_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_flextree_ref}>"
        DEFINITIONS ${pqc_flextree_definitions}
        COMPILE_OPTIONS -Wno-unused-parameter -Wno-unused-variable
        DEPENDS pqc)
endif()
