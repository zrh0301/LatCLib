# Core keeps the existing pqc/pqc_gf library boundary. Logical components
# declare generic operators separately from fixed-family protocol backends.
include("${CMAKE_CURRENT_LIST_DIR}/operators.cmake")
set(pqc_core_sources ${pqc_shared_sources})

set(pqc_core_private_includes
    "${PROJECT_SOURCE_DIR}/alg/dilithium"
    "${PROJECT_SOURCE_DIR}/alg/kyber")
set(pqc_core_public_includes ${PQC_PUBLIC_INCLUDE_DIRS}
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/alg/dilithium>"
    "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/alg/kyber>")

if(PQC_WITH_DILITHIUM)
    list(APPEND pqc_core_sources
        alg/dilithium/dili.c
        alg/dilithium/dili_sample.c
        alg/dilithium/pack.c)
endif()

if(PQC_WITH_KYBER)
    list(APPEND pqc_core_sources
        alg/kyber/kyber.c
        alg/kyber/kyber_sample.c
        alg/kyber/kyber_pack.c)
endif()

if(PQC_AES_EFFECTIVE STREQUAL "NI")
    set_source_files_properties(src/sym/aes.c PROPERTIES
        COMPILE_OPTIONS "-maes;-mavx2")
endif()

set(pqc_core_link_libraries "")
if(WIN32)
    list(APPEND pqc_core_link_libraries bcrypt)
else()
    list(APPEND pqc_core_link_libraries m)
endif()

pqc_add_variants(pqc
    SOURCES ${pqc_core_sources}
    INCLUDES ${pqc_core_private_includes}
    PUBLIC_INCLUDES ${pqc_core_public_includes}
    DEPENDS pqc_gf
    LINK_LIBRARIES ${pqc_core_link_libraries})

