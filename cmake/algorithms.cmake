# Shared core first; individual algorithm manifests keep their source lists,
# private namespace flags and backend-specific definitions together.
include("${CMAKE_CURRENT_LIST_DIR}/core.cmake")

foreach(pqc_module IN LISTS PQC_ALL_MODULES)
    # These two legacy implementations are part of libpqc itself.
    if(pqc_module MATCHES "^(DILITHIUM|KYBER)$")
        continue()
    endif()
    string(TOLOWER "${pqc_module}" pqc_module_file)
    if(PQC_WITH_${pqc_module})
        include("${CMAKE_CURRENT_LIST_DIR}/algorithms/${pqc_module_file}.cmake")
    endif()
endforeach()

# ---- Compatibility target: pqc_snova points at SNOVA R3 ----

if(PQC_WITH_SNOVA_R3)
    add_library(pqc_snova INTERFACE)
    target_link_libraries(pqc_snova INTERFACE ${PQC_LINK_pqc_snova_r3})
    set_property(GLOBAL APPEND PROPERTY PQC_LIBRARY_TARGETS pqc_snova)
endif()
