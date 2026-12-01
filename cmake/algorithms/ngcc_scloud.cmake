# ---- NGCC: Scloud+-128 AES (unstructured LWE with BW32 coding) ----
# The upstream reference/adapter sources remain available for comparison.
# Build only the local hardened scloud.c: both implementations export the same getter.

if(PQC_WITH_NGCC_SCLOUD)
    pqc_add_variants(pqc_ngcc_scloud
        SOURCES alg/ngcc_scloud/scloud.c
        INCLUDES "${PROJECT_SOURCE_DIR}/alg/ngcc_scloud"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
