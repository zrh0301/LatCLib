# Source ownership for libpqc. These are logical components, not new libraries:
# pqc/pqc_gf, installed headers, exported names and their ABI stay unchanged.
#
# Generic components contain arithmetic, coding, symmetric primitives and
# reusable support. Fixed-family components also contain protocol/encoding
# rules; they are shared by the listed algorithms, not generic math operators.
# Every component remains present regardless of PQC_WITH. Installed callers
# may already use these public backend symbols directly.

set(pqc_component_polynomial_kind generic)
set(pqc_component_polynomial_sources
    src/poly/fp32.c
    src/poly/fp16.c
    src/poly/poly16.c
    src/poly/poly16_pack.c
    src/poly/pow2.c
    src/poly/ntt16.c
    src/poly/ring.c
    src/poly/poly.c
    src/poly/poly_ntt.c
    src/poly/polyvec.c
    src/poly/ntt_table.c
    src/poly/ntt_compat.c
    src/poly/ring4171.c
    src/poly/ring769.c
    src/poly/ring257.c
    src/poly/ring1409.c
    src/poly/ring64513.c
    src/poly/ring7129.c
    src/poly/gf2x.c
    src/poly/poly_sample.c)

set(pqc_component_utility_kind generic)
set(pqc_component_utility_sources
    src/util/rand.c
    src/util/secure_clear.c
    src/util/ct.c
    src/util/combinatorics.c
    src/tree/merkle.c)

set(pqc_component_symmetric_kind generic)
set(pqc_component_symmetric_sources
    src/sym/keccak.c
    src/sym/aes.c
    src/sym/sm3.c)

# Submission-compatible mappers/DRNG have their own byte contracts. Keeping
# them separate from sym/ avoids presenting them as new primitive designs.
set(pqc_component_ngcc_hash_kind support)
set(pqc_component_ngcc_hash_sources
    src/ngcc/auxfunc.c
    src/ngcc/drng.c
    src/ngcc/xof.c
    src/ngcc/hash_stream.c)

set(pqc_component_code_kind generic)
set(pqc_component_code_sources
    src/code/reed_muller.c
    src/code/bch_t2.c
    src/gf/gf256_11d_fft.c)
# The GF(256)/0x11d FFT is owned by pqc despite its physical gf/ path. It calls
# secure_clear from pqc and field arithmetic from pqc_gf. Moving it alone into
# pqc_gf would introduce a reverse dependency to pqc, which already links gf.
# Preserve this ownership and the existing exported symbols in this refactor.

set(pqc_component_triq128_kind fixed_family)
set(pqc_component_triq128_consumers NGCC_TRIQ_KEM NGCC_TRIQ_KEX)
set(pqc_component_triq128_sources
    src/ngcc/triq128/code.c
    src/ngcc/triq128/reed_solomon.c
    src/ngcc/triq128/symmetric.c
    src/ngcc/triq128/sampling.c
    src/ngcc/triq128/pke.c
    src/ngcc/triq128/kem.c)

set(pqc_component_ngcc_rng_kind support)
set(pqc_component_ngcc_rng_sources src/ngcc/rng.c)

set(pqc_component_nev_r1_kind fixed_family)
set(pqc_component_nev_r1_consumers NGCC_NEV NGCC_NEV_AKE)
set(pqc_component_nev_r1_sources src/ngcc/nev_r1.c)

set(pqc_component_plac512star_kind fixed_family)
set(pqc_component_plac512star_consumers NGCC_CRETAKE NGCC_POLARLAC)
set(pqc_component_plac512star_sources
    src/ngcc/plac512star/core.c
    src/ngcc/plac512star/fft.c
    src/ngcc/plac512star/pke.c
    src/ngcc/plac512star/polar.c
    src/ngcc/plac512star/poly.c
    src/ngcc/plac512star/sample.c
    src/ngcc/plac512star/twopke.c)

set(pqc_component_bw128_kind fixed_family)
set(pqc_component_bw128_consumers NGCC_BWKEM NGCC_AFS_KEX)
set(pqc_component_bw128_sources
    src/ngcc/bw128/afs.c
    src/ngcc/bw128/BWcoding.c
    src/ngcc/bw128/cbd.c
    src/ngcc/bw128/indcpa.c
    src/ngcc/bw128/kem.c
    src/ngcc/bw128/ntt.c
    src/ngcc/bw128/poly.c
    src/ngcc/bw128/polyvec.c
    src/ngcc/bw128/reduce.c
    src/ngcc/bw128/symmetric-iccs.c
    src/ngcc/bw128/verify.c)

set(pqc_component_configuration_kind support)
set(pqc_component_configuration_sources src/core/pqc_conf.c)

# Preserve the previous compilation order as well as the complete source set.
set(pqc_core_components
    polynomial utility symmetric ngcc_hash code triq128 ngcc_rng nev_r1
    plac512star bw128 configuration)
set(pqc_shared_sources "")
set(pqc_shared_source_owners "")
foreach(pqc_component IN LISTS pqc_core_components)
    if(NOT pqc_component_${pqc_component}_kind MATCHES "^(generic|support|fixed_family)$")
        message(FATAL_ERROR "Unknown kind for core component ${pqc_component}")
    endif()
    if(NOT pqc_component_${pqc_component}_sources)
        message(FATAL_ERROR "Core component ${pqc_component} has no sources")
    endif()
    if(pqc_component_${pqc_component}_kind STREQUAL "fixed_family" AND
       NOT pqc_component_${pqc_component}_consumers)
        message(FATAL_ERROR "Fixed-family component ${pqc_component} has no consumers")
    endif()
    foreach(pqc_consumer IN LISTS pqc_component_${pqc_component}_consumers)
        if(NOT pqc_consumer IN_LIST PQC_ALL_MODULES)
            message(FATAL_ERROR "Unknown consumer ${pqc_consumer} of ${pqc_component}")
        endif()
    endforeach()
    foreach(pqc_source IN LISTS pqc_component_${pqc_component}_sources)
        if(NOT pqc_source MATCHES "^src/[A-Za-z0-9_/.-]+\\.c$" OR
           pqc_source MATCHES "(^|/)\\.\\.(/|$)" OR
           NOT EXISTS "${PROJECT_SOURCE_DIR}/${pqc_source}")
            message(FATAL_ERROR "Invalid shared source ${pqc_source} in ${pqc_component}")
        endif()
        list(FIND pqc_shared_sources "${pqc_source}" pqc_source_index)
        if(NOT pqc_source_index EQUAL -1)
            list(GET pqc_shared_source_owners ${pqc_source_index} pqc_previous_owner)
            message(FATAL_ERROR
                "Shared source ${pqc_source} belongs to both ${pqc_previous_owner} and ${pqc_component}")
        endif()
        list(APPEND pqc_shared_sources "${pqc_source}")
        list(APPEND pqc_shared_source_owners "${pqc_component}")
    endforeach()
endforeach()
