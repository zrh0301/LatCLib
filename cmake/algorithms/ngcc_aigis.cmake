# ---- NGCC: Aigis-Enc+ (round-1 KEM candidate, module-LWE) ----

if(PQC_WITH_NGCC_AIGIS)
    set(pqc_aigis_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis/reference")
    set(pqc_aigis_namespace "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis/namespace.h")

    pqc_add_variants(pqc_ngcc_aigis
        SOURCES
            "${pqc_aigis_ref}/kem.c"
            "${pqc_aigis_ref}/owcpa.c"
            alg/ngcc_aigis/adapter.c
        INCLUDES
            "${pqc_aigis_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_aigis_ref}>"
        DEFINITIONS PARAMS=1
        COMPILE_OPTIONS -include "${pqc_aigis_namespace}"
        DEPENDS pqc)
endif()
