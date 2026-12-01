# ---- NGCC: DOVE (round-1 signature candidate, UOV over GF(256)) ----

if(PQC_WITH_NGCC_DOVE)
    set(pqc_dove_ref "${PROJECT_SOURCE_DIR}/alg/ngcc_dove/reference")

    set(pqc_dove_definitions DOVE_PARAM_SET=DOVE${PQC_NGCC_DOVE_PARAM})
    if(PQC_NGCC_DOVE_BIND_SALT)
        list(APPEND pqc_dove_definitions DOVE_BIND_SALT=1)
    endif()

    pqc_add_variants(pqc_ngcc_dove
        SOURCES
            "${pqc_dove_ref}/SIG_AlgorithmInstance.c"
            alg/ngcc_dove/adapter.c
        INCLUDES "${pqc_dove_ref}"
        PUBLIC_INCLUDES ${PQC_PUBLIC_INCLUDE_DIRS}
            "$<BUILD_INTERFACE:${pqc_dove_ref}>"
        PUBLIC_DEFINITIONS ${pqc_dove_definitions}
        COMPILE_OPTIONS -Wno-unused-parameter -Wno-unused-variable
        DEPENDS pqc)
endif()
