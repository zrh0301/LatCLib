# ---- NGCC_AFS_KEX (C128) ----
if(PQC_WITH_NGCC_AFS_KEX)
    pqc_add_variants(pqc_ngcc_afs_kex
        SOURCES alg/ngcc_afs_kex/afs_kex.c
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
