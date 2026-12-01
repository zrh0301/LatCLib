# Included from Test/CMakeLists.txt; paths remain relative to Test/.

# ---- NGCC round-1 candidates ----

pqc_add_test(ngcc_test_helpers SOURCES ngcc/test_ngcc_test_helpers.c LABELS ngcc)

pqc_add_test(ngcc_rng_contract SOURCES ngcc/test_ngcc_rng.c LIBS ${PQC_LINK_pqc})

# Fault injection compiles the real implementation with test-only allocator
# substitutions; production targets retain their normal allocator and ABI.
pqc_add_test(ngcc_drng_failure_regression
    SOURCES ngcc/test_ngcc_drng_failures.c LIBS ${PQC_LINK_pqc}
    LABELS ngcc)

pqc_add_test(ngcc_aux_failure_regression
    SOURCES ngcc/test_ngcc_aux_failures.c LIBS ${PQC_LINK_pqc}
    LABELS ngcc)

set(pqc_new_ngcc_libraries "")

foreach(algorithm octarine bwkem frost phoenix ntre scloud dtrulight mito flit zen compass qingluan lore nev compass_sig ctl cedrus_c viper cedrus_alpha rudraksh hare chinith triq_kem qube scabbard oaep galas dkem weaver greatwall polarlac)
    string(TOUPPER "${algorithm}" algorithm_upper)
    if(PQC_WITH_NGCC_${algorithm_upper})
        list(APPEND pqc_new_ngcc_libraries ${PQC_LINK_pqc_ngcc_${algorithm}})
    endif()
endforeach()

if(pqc_new_ngcc_libraries)
    find_package(Threads REQUIRED)
    pqc_add_ngcc_test(ngcc_public_key_threads
        SOURCES ngcc/test_public_key_threads.c
        LIBS ${pqc_new_ngcc_libraries} Threads::Threads)
endif()

set(pqc_ngcc_link_defs "")

set(pqc_ngcc_link_libs "")

foreach(module IN LISTS PQC_ALL_MODULES)
    if(module MATCHES "^NGCC_" AND PQC_WITH_${module})
        string(REGEX REPLACE "^NGCC_" "" algorithm_upper "${module}")
        string(TOLOWER "${algorithm_upper}" algorithm)
        list(APPEND pqc_ngcc_link_defs PQC_NGCC_LINK_TEST_${algorithm_upper})
        list(APPEND pqc_ngcc_link_libs ${PQC_LINK_pqc_ngcc_${algorithm}})
    endif()
endforeach()

list(LENGTH pqc_ngcc_link_libs pqc_ngcc_link_count)

if(pqc_ngcc_link_count GREATER 1)
    if(PQC_WITH_SNOVA_R3)
        list(APPEND pqc_ngcc_link_defs PQC_NGCC_LINK_TEST_SNOVA)
        list(APPEND pqc_ngcc_link_libs ${PQC_LINK_pqc_snova_r3})
    endif()
    pqc_add_ngcc_test(ngcc_coexistence
        SOURCES ngcc/test_link.c LIBS ${pqc_ngcc_link_libs}
        DEFINITIONS ${pqc_ngcc_link_defs})
endif()

if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    pqc_add_ngcc_test(ngcc_xof_correctness SOURCES ngcc/test_xof.c LIBS ${PQC_LINK_pqc})
    target_link_options(ngcc_xof_correctness PRIVATE -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
endif()

if(PQC_STLIB AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND NOT APPLE)
    pqc_add_ngcc_test(ngcc_hash_stream_correctness SOURCES ngcc/test_hash_stream.c LIBS ${PQC_LINK_pqc})
    target_link_options(ngcc_hash_stream_correctness PRIVATE -Wl,--wrap=sm3_init -Wl,--wrap=sm3_update -Wl,--wrap=sm3_final)
endif()
