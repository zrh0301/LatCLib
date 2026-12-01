# ---- NGCC: Octarine-128 (radical-ring LWR signature) ----

if(PQC_WITH_NGCC_OCTARINE)
    set(pqc_octarine_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_octarine/reference")
    pqc_add_variants(pqc_ngcc_octarine
        SOURCES
            alg/ngcc_octarine/adapter.c
            "${pqc_octarine_ref}/sign.c"
            "${pqc_octarine_ref}/sign_ring.c"
            "${pqc_octarine_ref}/crt.c"
            "${pqc_octarine_ref}/arith/fprime.c"
            "${pqc_octarine_ref}/arith/poly.c"
            "${pqc_octarine_ref}/arith/ring.c"
            "${pqc_octarine_ref}/arith/packing.c"
            "${pqc_octarine_ref}/arith/uniform.c"
        INCLUDES "${pqc_octarine_ref}" "${pqc_octarine_ref}/arith"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
        DEPENDS pqc)
endif()
