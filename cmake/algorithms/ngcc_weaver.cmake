# ---- NGCC_WEAVER (128) ----
if(PQC_WITH_NGCC_WEAVER)
    pqc_add_variants(pqc_ngcc_weaver
        SOURCES alg/ngcc_weaver/weaver.c
            alg/ngcc_weaver/pke.c
            alg/ngcc_weaver/codec.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
