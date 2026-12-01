# Included from Test/CMakeLists.txt; paths remain relative to Test/.

if(PQC_WITH_NGCC_AIGIS)
    pqc_add_ngcc_test(ngcc_aigis_kat
        SOURCES ngcc/test_aigis_kat.c
        LIBS ${PQC_LINK_pqc_ngcc_aigis}
        DEFINITIONS
            PARAMS=1
            PQC_AIGIS_KAT_FILE="${PROJECT_SOURCE_DIR}/Test/ngcc/vectors/KAT_KEM_Aigis-enc1.txt")
    # The reference entry points are force-prefixed with the same namespace
    # header that the library target uses.
    target_compile_options(ngcc_aigis_kat PRIVATE
        -include "${PROJECT_SOURCE_DIR}/alg/ngcc_aigis/namespace.h")
endif()

# Aigis keeps its fixture/namespace-specific KAT above; the public KEM
# contract and performance cases are common to all listed implementations.
foreach(algorithm aigis bwkem frost ntre scloud dtrulight mito flit zen compass lore nev ctl viper rudraksh hare triq_kem qube scabbard oaep dkem weaver polarlac)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_NGCC_${algorithm_upper})
        if(NOT algorithm STREQUAL "aigis")
            pqc_add_ngcc_test(ngcc_${algorithm}_kat
                SOURCES ngcc/test_${algorithm}_kat.c
                LIBS ${PQC_LINK_pqc_ngcc_${algorithm}})
            target_include_directories(ngcc_${algorithm}_kat PRIVATE
                "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}"
                "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}/reference")
        endif()
        pqc_add_test(kem_ngcc_${algorithm}_correctness
            SOURCES kem/test_kem_api.c
            LIBS ${PQC_LINK_pqc_ngcc_${algorithm}}
            DEFINITIONS PQC_KEM_GETTER=pqc_ngcc_${algorithm}_algorithm
            TIMEOUT 600 LABELS kem)
        if(algorithm STREQUAL "ntre")
            target_compile_definitions(kem_ngcc_ntre_correctness PRIVATE
                PQC_KEM_IMPLICIT_REJECTION=0)
        endif()
        pqc_add_test_executable(kem_ngcc_${algorithm}_performance
            SOURCES perf/test_kem_perf.c
            LIBS ${PQC_LINK_pqc_ngcc_${algorithm}}
            DEFINITIONS PQC_KEM_GETTER=pqc_ngcc_${algorithm}_algorithm)
        foreach(case keypair encaps decaps)
            pqc_add_perf_case(kem_ngcc_${algorithm}_${case}_performance
                kem_ngcc_${algorithm}_performance ${case})
        endforeach()
    endif()
endforeach()

# These tests compile their algorithm implementation directly and link core.
foreach(algorithm frost scloud)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_NGCC_${algorithm_upper})
        pqc_add_ngcc_test(ngcc_${algorithm}_hardening
            SOURCES ngcc/test_${algorithm}_hardening.c LIBS ${PQC_LINK_pqc})
    endif()
endforeach()

# BW-KEM and NTRE share the same hardening/fault-injection registration.
foreach(algorithm bwkem ntre)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_NGCC_${algorithm_upper})
        pqc_add_ngcc_test(ngcc_${algorithm}_hardening
            SOURCES ngcc/test_${algorithm}_hardening.c
            LIBS ${PQC_LINK_pqc_ngcc_${algorithm}})
        target_include_directories(ngcc_${algorithm}_hardening PRIVATE
            "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}"
            "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}/reference")
        if(PQC_STLIB)
            pqc_add_ngcc_test(ngcc_${algorithm}_failures
                SOURCES ngcc/test_${algorithm}_failures.c
                LIBS ${PQC_LINK_pqc_ngcc_${algorithm}})
            target_include_directories(ngcc_${algorithm}_failures PRIVATE
                "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}"
                "${PROJECT_SOURCE_DIR}/alg/ngcc_${algorithm}/reference")
            target_link_options(ngcc_${algorithm}_failures PRIVATE
                -Wl,--wrap=pseudoXOF -Wl,--wrap=sm3hash -Wl,--wrap=malloc)
        endif()
    endif()
endforeach()

if(PQC_WITH_NGCC_MITO AND PQC_STLIB)
    pqc_add_ngcc_test(ngcc_mito_hardening
        SOURCES ngcc/test_mito_hardening.c LIBS ${PQC_LINK_pqc_ngcc_mito})
    target_link_options(ngcc_mito_hardening PRIVATE
        -Wl,--wrap=pseudohash -Wl,--wrap=get_random_number
        -Wl,--wrap=init_random_number -Wl,--wrap=malloc)
endif()

if(PQC_WITH_NGCC_DTRULIGHT)
    pqc_add_ngcc_test(ngcc_dtrulight_hardening
        SOURCES ngcc/test_dtrulight_hardening.c LIBS ${PQC_LINK_pqc_ngcc_dtrulight})
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_dtrulight_failures
            SOURCES ngcc/test_dtrulight_failures.c LIBS ${PQC_LINK_pqc_ngcc_dtrulight})
        target_link_options(ngcc_dtrulight_failures PRIVATE
            -Wl,--wrap=pseudohash -Wl,--wrap=pseudoXOF
            -Wl,--wrap=init_random_number -Wl,--wrap=get_random_number
            -Wl,--wrap=pqc_randombytes -Wl,--wrap=pqc_dtrulight_poly_baseinv
            -Wl,--wrap=pqc_dtrulight_poly_basemul)
    endif()
endif()

if(PQC_WITH_NGCC_FLIT)
    pqc_add_ngcc_test(ngcc_flit_contracts
        SOURCES ngcc/test_flit_contracts.c LIBS ${PQC_LINK_pqc_ngcc_flit})
    target_include_directories(ngcc_flit_contracts PRIVATE
        "${PROJECT_SOURCE_DIR}/alg/ngcc_flit"
        "${PROJECT_SOURCE_DIR}/alg/ngcc_flit/reference")
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_flit_failures
            SOURCES ngcc/test_flit_failures.c LIBS ${PQC_LINK_pqc_ngcc_flit})
        target_include_directories(ngcc_flit_failures PRIVATE
            "${PROJECT_SOURCE_DIR}/alg/ngcc_flit"
            "${PROJECT_SOURCE_DIR}/alg/ngcc_flit/reference")
        target_link_options(ngcc_flit_failures PRIVATE
            -Wl,--wrap=sm3hash -Wl,--wrap=pseudohash
            -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_flit_poly_baseinv
            -Wl,--wrap=pqc_gf2x_mul_cyclic)
    endif()
endif()

if(PQC_WITH_NGCC_ZEN AND PQC_STLIB)
    pqc_add_ngcc_test(ngcc_zen_hardening SOURCES ngcc/test_zen_hardening.c LIBS ${PQC_LINK_pqc_ngcc_zen})
    target_link_options(ngcc_zen_hardening PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pseudohash -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_gf2x_mul_cyclic)
endif()

if(PQC_WITH_NGCC_COMPASS)
    pqc_add_ngcc_test(ngcc_compass_contracts SOURCES ngcc/test_compass_contracts.c LIBS ${PQC_LINK_pqc_ngcc_compass})
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_compass_failures SOURCES ngcc/test_compass_failures.c LIBS ${PQC_LINK_pqc_ngcc_compass})
        target_link_options(ngcc_compass_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pseudohash -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_ntt256_interleaved_mont_mul)
    endif()
endif()

if(PQC_WITH_NGCC_LORE)
    pqc_add_ngcc_test(ngcc_lore_contracts SOURCES ngcc/test_lore_contracts.c LIBS ${PQC_LINK_pqc_ngcc_lore})
    if(PQC_STLIB)
        pqc_add_ngcc_test(ngcc_lore_failures SOURCES ngcc/test_lore_failures.c LIBS ${PQC_LINK_pqc_ngcc_lore})
        target_link_options(ngcc_lore_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pseudohash -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_gf2x_mul_cyclic)
    endif()
endif()

if(PQC_WITH_NGCC_NEV)
    target_compile_definitions(kem_ngcc_nev_correctness PRIVATE PQC_KEM_IMPLICIT_REJECTION=0)
    pqc_add_ngcc_test(ngcc_nev_contracts SOURCES ngcc/test_nev_contracts.c LIBS ${PQC_LINK_pqc_ngcc_nev})
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_nev_failures SOURCES ngcc/test_nev_failures.c LIBS ${PQC_LINK_pqc_ngcc_nev})
        target_link_options(ngcc_nev_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_q1409_mont2_inverse)
    endif()
endif()

if(PQC_WITH_NGCC_CTL)
    target_compile_definitions(kem_ngcc_ctl_correctness PRIVATE PQC_KEM_CORRUPT_BYTE=472)
    pqc_add_ngcc_test(ngcc_ctl_contracts SOURCES ngcc/test_ctl_contracts.c LIBS ${PQC_LINK_pqc_ngcc_ctl})
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_ctl_failures SOURCES ngcc/test_ctl_failures.c LIBS ${PQC_LINK_pqc_ngcc_ctl})
        target_link_options(ngcc_ctl_failures PRIVATE -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_ctl_ref_keygen_make_fg)
    endif()
endif()

if(PQC_WITH_NGCC_VIPER)
    pqc_add_ngcc_test(ngcc_viper_contracts SOURCES ngcc/test_viper_contracts.c LIBS ${PQC_LINK_pqc_ngcc_viper})
    pqc_add_ngcc_test(ngcc_viper_mu SOURCES ngcc/test_viper_mu.c LIBS ${PQC_LINK_pqc_ngcc_viper})
    pqc_add_ngcc_test(ngcc_viper_e8 SOURCES ngcc/test_viper_e8.c LIBS ${PQC_LINK_pqc_ngcc_viper})
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_viper_failures SOURCES ngcc/test_viper_failures.c LIBS ${PQC_LINK_pqc_ngcc_viper})
        target_link_options(ngcc_viper_failures PRIVATE -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_poly256_mul_negacyclic_pow2)
    endif()
endif()

if(PQC_WITH_NGCC_RUDRAKSH)
    foreach(case contracts codec)
        pqc_add_ngcc_test(ngcc_rudraksh_${case} SOURCES ngcc/test_rudraksh_${case}.c LIBS ${PQC_LINK_pqc_ngcc_rudraksh})
    endforeach()
    target_include_directories(ngcc_rudraksh_codec PRIVATE "${PROJECT_SOURCE_DIR}/alg/ngcc_rudraksh/reference")
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_rudraksh_failures SOURCES ngcc/test_rudraksh_failures.c LIBS ${PQC_LINK_pqc_ngcc_rudraksh})
        target_link_options(ngcc_rudraksh_failures PRIVATE -Wl,--wrap=pseudoXOF)
    endif()
endif()

if(PQC_WITH_NGCC_HARE)
    foreach(case contracts codec)
        pqc_add_ngcc_test(ngcc_hare_${case} SOURCES ngcc/test_hare_${case}.c LIBS ${PQC_LINK_pqc_ngcc_hare})
    endforeach()
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_hare_failures SOURCES ngcc/test_hare_failures.c LIBS ${PQC_LINK_pqc_ngcc_hare})
        target_link_options(ngcc_hare_failures PRIVATE -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_gf2x_mul_cyclic -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes)
    endif()
endif()

if(PQC_WITH_NGCC_TRIQ_KEM)
    pqc_add_ngcc_test(ngcc_triq_kem_contracts SOURCES ngcc/test_triq_kem_contracts.c LIBS ${PQC_LINK_pqc_ngcc_triq_kem})
endif()

if(PQC_WITH_NGCC_QUBE)
    foreach(case contracts sampler codec)
        pqc_add_ngcc_test(ngcc_qube_${case} SOURCES ngcc/test_qube_${case}.c LIBS ${PQC_LINK_pqc_ngcc_qube})
    endforeach()
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_qube_failures SOURCES ngcc/test_qube_failures.c LIBS ${PQC_LINK_pqc_ngcc_qube})
        target_link_options(ngcc_qube_failures PRIVATE -Wl,--wrap=pqc_qube_hash -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes -Wl,--wrap=pqc_ngcc_xof_range -Wl,--wrap=pqc_gf2x_mul_cyclic -Wl,--wrap=pqc_reed_muller_encode -Wl,--wrap=pqc_reed_muller_decode -Wl,--wrap=pqc_gf256_11d_fft16 -Wl,--wrap=pqc_gf256_11d_fft16_roots_xor -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
    endif()
endif()

if(PQC_WITH_NGCC_SCABBARD)
    pqc_add_ngcc_test(ngcc_scabbard_contracts SOURCES ngcc/test_scabbard_contracts.c LIBS ${PQC_LINK_pqc_ngcc_scabbard})
    pqc_add_ngcc_test(ngcc_scabbard_codec SOURCES ngcc/test_scabbard_codec.c LIBS ${PQC_LINK_pqc})
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_scabbard_failures SOURCES ngcc/test_scabbard_failures.c LIBS ${PQC_LINK_pqc_ngcc_scabbard})
        target_link_options(ngcc_scabbard_failures PRIVATE -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes -Wl,--wrap=pqc_poly64_mul_negacyclic_pow2)
    endif()
endif()

if(PQC_WITH_NGCC_OAEP)
    target_compile_definitions(kem_ngcc_oaep_correctness PRIVATE PQC_KEM_IMPLICIT_REJECTION=0)
    foreach(case contracts codec)
        pqc_add_ngcc_test(ngcc_oaep_${case} SOURCES ngcc/test_oaep_${case}.c LIBS ${PQC_LINK_pqc_ngcc_oaep})
    endforeach()
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_oaep_failures SOURCES ngcc/test_oaep_failures.c LIBS ${PQC_LINK_pqc_ngcc_oaep})
        target_link_options(ngcc_oaep_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pseudoXOF -Wl,--wrap=pqc_oaep_inverse)
    endif()
endif()

if(PQC_WITH_NGCC_DKEM)
    foreach(case contracts codec)
        pqc_add_ngcc_test(ngcc_dkem_${case} SOURCES ngcc/test_dkem_${case}.c LIBS ${PQC_LINK_pqc_ngcc_dkem})
    endforeach()
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_dkem_failures SOURCES ngcc/test_dkem_failures.c LIBS ${PQC_LINK_pqc_ngcc_dkem})
        target_link_options(ngcc_dkem_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes -Wl,--wrap=pqc_ntt256_interleaved_mont_mul)
    endif()
endif()

if(PQC_WITH_NGCC_WEAVER)
    foreach(case contracts codec)
        pqc_add_ngcc_test(ngcc_weaver_${case} SOURCES ngcc/test_weaver_${case}.c LIBS ${PQC_LINK_pqc_ngcc_weaver})
    endforeach()
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_weaver_failures SOURCES ngcc/test_weaver_failures.c LIBS ${PQC_LINK_pqc_ngcc_weaver})
        target_link_options(ngcc_weaver_failures PRIVATE -Wl,--wrap=sm3hash -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes -Wl,--wrap=pqc_bch_t2_encode -Wl,--wrap=pqc_bch_t2_decode)
    endif()
endif()

if(PQC_WITH_NGCC_POLARLAC)
    foreach(case contracts public threads)
        pqc_add_ngcc_test(ngcc_polarlac_${case} SOURCES ngcc/test_polarlac_${case}.c LIBS ${PQC_LINK_pqc_ngcc_polarlac})
    endforeach()
    find_package(Threads REQUIRED)
    target_link_libraries(ngcc_polarlac_threads PRIVATE Threads::Threads)
    if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
        pqc_add_ngcc_test(ngcc_polarlac_failures SOURCES ngcc/test_polarlac_failures.c LIBS ${PQC_LINK_pqc_ngcc_polarlac})
        target_link_options(ngcc_polarlac_failures PRIVATE -Wl,--wrap=pqc_ngcc_xof_init -Wl,--wrap=pqc_ngcc_xof_bytes -Wl,--wrap=pqc_plac_fft_within_bound_int16 -Wl,--wrap=pqc_randombytes)
    endif()
endif()
