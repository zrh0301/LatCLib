# ---- NGCC: Phoenix-SHAKE-128f (hash-based signature) ----

if(PQC_WITH_NGCC_PHOENIX)
    set(pqc_phoenix_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_phoenix/reference")
    pqc_add_variants(pqc_ngcc_phoenix
        SOURCES
            alg/ngcc_phoenix/adapter.c
            "${pqc_phoenix_ref}/address.c"
            "${pqc_phoenix_ref}/counter.c"
            "${pqc_phoenix_ref}/gwots.c"
            "${pqc_phoenix_ref}/gwotsx1.c"
            "${pqc_phoenix_ref}/hash_shake.c"
            "${pqc_phoenix_ref}/merkle.c"
            "${pqc_phoenix_ref}/octopus.c"
            "${pqc_phoenix_ref}/sign.c"
            "${pqc_phoenix_ref}/tfors.c"
            "${pqc_phoenix_ref}/thash_shake_simple.c"
            "${pqc_phoenix_ref}/utils.c"
            "${pqc_phoenix_ref}/utilsx1.c"
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_phoenix"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
