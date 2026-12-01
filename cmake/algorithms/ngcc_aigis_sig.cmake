# ---- NGCC: Aigis-Sig+ (round-1 signature candidate, module-LWE/SIS) ----

if(PQC_WITH_NGCC_AIGIS_SIG)
    set(pqc_aigis_sig_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis_sig/reference")
    set(pqc_aigis_sig_namespace
        "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis_sig/namespace.h")

    set(pqc_aigis_sig_definitions PARAMS=1)
    if(PQC_NGCC_AIGIS_SIG_STRICT)
        list(APPEND pqc_aigis_sig_definitions PQC_NGCC_AIGIS_SIG_STRICT)
    endif()

    pqc_add_variants(pqc_ngcc_aigis_sig
        SOURCES
            "${pqc_aigis_sig_ref}/sign.c"
            "${pqc_aigis_sig_ref}/polyvec.c"
            "${pqc_aigis_sig_ref}/packing.c"
            "${pqc_aigis_sig_ref}/poly.c"
            "${pqc_aigis_sig_ref}/rounding.c"
            "${pqc_aigis_sig_ref}/hashkdf.c"
            "${pqc_aigis_sig_ref}/pspm.c"
            "${pqc_aigis_sig_ref}/SIG_AlgorithmInstance.c"
            alg/ngcc_aigis_sig/adapter.c
        INCLUDES
            "${pqc_aigis_sig_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_aigis_sig_ref}>"
        DEFINITIONS ${pqc_aigis_sig_definitions}
        COMPILE_OPTIONS -Wno-unused-parameter -Wno-unused-variable
            -include "${pqc_aigis_sig_namespace}"
        DEPENDS pqc)
endif()
