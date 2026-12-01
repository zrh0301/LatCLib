# Build options, module selection and parameter validation.
# All public switches use the PQC_ prefix, following the relic-toolkit style.
include("${CMAKE_CURRENT_LIST_DIR}/modules.cmake")

set(PQC_ARCH "AUTO" CACHE STRING "Target architecture: AUTO, X64 or A64")
set_property(CACHE PQC_ARCH PROPERTY STRINGS AUTO X64 A64)

set(PQC_BACKEND "AUTO" CACHE STRING "Signature backend: AUTO, AVX2, GFNI or NEON")
set_property(CACHE PQC_BACKEND PROPERTY STRINGS AUTO AVX2 GFNI NEON)

set(PQC_GF_BACKEND "AUTO" CACHE STRING "GF backend: AUTO, AVX2, GFNI or NEON")
set_property(CACHE PQC_GF_BACKEND PROPERTY STRINGS AUTO AVX2 GFNI NEON)

set(PQC_AES "AUTO" CACHE STRING "AES backend: AUTO, C or NI")
set_property(CACHE PQC_AES PROPERTY STRINGS AUTO C NI)

string(REPLACE ";" ", " PQC_MODULE_CHOICES "${PQC_ALL_MODULES}")
set(PQC_WITH "ALL" CACHE STRING "Modules to build: ALL or a list of ${PQC_MODULE_CHOICES}")

option(PQC_SHLIB "Build shared libraries" ON)
option(PQC_STLIB "Build static libraries" ON)
option(PQC_TESTS "Build automated tests" ON)
option(PQC_LONG_TESTS "Enable multi-gigabyte input regressions on Unix" OFF)
option(PQC_PERF_TESTS "Enable performance tests in CTest" OFF)
option(PQC_INSTALL "Generate installation rules" ON)
option(PQC_NATIVE "Optimize for the build host CPU" OFF)
option(PQC_SANITIZERS "Enable AddressSanitizer and UBSan" OFF)
option(PQC_STRIP "Remove unused code and data" OFF)
set(PQC_CFLAGS "" CACHE STRING "Extra compiler flags appended to every target")

if(NOT PQC_SHLIB AND NOT PQC_STLIB)
    message(FATAL_ERROR "At least one of PQC_SHLIB or PQC_STLIB must be enabled")
endif()

# Expand PQC_WITH into one boolean per module.
string(TOUPPER "${PQC_WITH}" PQC_WITH_UPPER)
string(REPLACE "," ";" PQC_WITH_UPPER "${PQC_WITH_UPPER}")

if(PQC_WITH_UPPER STREQUAL "ALL")
    set(PQC_WITH_EFFECTIVE ${PQC_ALL_MODULES})
else()
    set(PQC_WITH_EFFECTIVE ${PQC_WITH_UPPER})
endif()

foreach(module ${PQC_ALL_MODULES})
    list(FIND PQC_WITH_EFFECTIVE ${module} module_index)
    if(module_index EQUAL -1)
        set(PQC_WITH_${module} OFF)
    else()
        set(PQC_WITH_${module} ON)
    endif()
endforeach()

foreach(module ${PQC_WITH_EFFECTIVE})
    list(FIND PQC_ALL_MODULES ${module} module_index)
    if(module_index EQUAL -1)
        string(REPLACE ";" " " PQC_ALL_MODULES_TEXT "${PQC_ALL_MODULES}")
        message(FATAL_ERROR
            "Unknown module PQC_WITH=${module}, choose from: ${PQC_ALL_MODULES_TEXT}")
    endif()
endforeach()
list(REMOVE_DUPLICATES PQC_WITH_EFFECTIVE)

if(NOT PQC_WITH_EFFECTIVE)
    message(FATAL_ERROR "PQC_WITH selects no module")
endif()

# Registry parameters retain their original cache names, defaults and C types.
foreach(parameter IN LISTS PQC_PARAMETER_OPTIONS)
    set(${parameter} "${${parameter}_DEFAULT}" CACHE STRING "${${parameter}_DESCRIPTION}")
    set_property(CACHE ${parameter} PROPERTY STRINGS ${${parameter}_VALUES})
endforeach()

# Former public spelling remains accepted; expose the precise AES profile.
if(PQC_NGCC_SCLOUD_PARAM STREQUAL "128")
    set(PQC_NGCC_SCLOUD_PARAM "128-AES" CACHE STRING
        "${PQC_NGCC_SCLOUD_PARAM_DESCRIPTION}" FORCE)
endif()
foreach(parameter IN LISTS PQC_PARAMETER_OPTIONS)
    list(FIND ${parameter}_VALUES "${${parameter}}" parameter_index)
    if(parameter_index EQUAL -1)
        string(REPLACE ";" ", " choices "${${parameter}_VALUES}")
        message(FATAL_ERROR "${parameter} must be one of: ${choices}")
    endif()
endforeach()

option(PQC_NGCC_DOVE_BIND_SALT
    "Bind the DOVE signature salt into the target (sign-09-1 hardening)" OFF)
option(PQC_NGCC_FLEXTREE_STRICT
    "Check the exact OTS trailing bits (sign-11-7); signatures change, so the published KAT no longer applies" OFF)
option(PQC_NGCC_AIGIS_SIG_STRICT
    "Give every challenge coefficient its own sign bit (sign-01-5); signatures change, so the published KAT no longer applies" OFF)

# Generated configuration keeps all public feature/parameter macros, including
# disabled modules. Text summaries contain metadata only, never getter pointers.
set(PQC_CONF_MODULE_DEFINES "")
set(PQC_CONF_MODULES_TEXT "")
set(PQC_PACKAGE_COMPONENTS "")
foreach(module IN LISTS PQC_ALL_MODULES)
    string(TOLOWER "${module}" module_lower)
    set(PQC_CONF_WITH_${module} ${PQC_WITH_${module}})
    set(enabled 0)
    if(PQC_WITH_${module})
        set(enabled 1)
        string(APPEND PQC_CONF_MODULES_TEXT "${module_lower} ")
    endif()
    string(APPEND PQC_CONF_MODULE_DEFINES "#define PQC_CONF_WITH_${module} ${enabled}\n")
    string(APPEND PQC_PACKAGE_COMPONENTS "set(pqc_${module_lower}_FOUND ${enabled})\n")
endforeach()
string(STRIP "${PQC_CONF_MODULES_TEXT}" PQC_CONF_MODULES_TEXT)

set(PQC_CONF_PARAMETER_DEFINES "")
set(PQC_CONF_PARAMETERS_TEXT "")
foreach(parameter IN LISTS PQC_PARAMETER_OPTIONS)
    string(REGEX REPLACE "^PQC_" "" parameter_suffix "${parameter}")
    string(TOLOWER "${parameter_suffix}" parameter_label)
    set(value "${${parameter}}")
    if(${parameter}_C_TYPE STREQUAL "STRING")
        set(value "\"${value}\"")
    endif()
    string(APPEND PQC_CONF_PARAMETER_DEFINES "#define PQC_CONF_${parameter_suffix} ${value}\n")
    string(APPEND PQC_CONF_PARAMETERS_TEXT "${parameter_label}=${${parameter}} ")
endforeach()
if(PQC_NGCC_FLEXTREE_STRICT)
    string(APPEND PQC_CONF_PARAMETERS_TEXT "ngcc_flextree_strict=1 ")
endif()
if(PQC_NGCC_AIGIS_SIG_STRICT)
    string(APPEND PQC_CONF_PARAMETERS_TEXT "ngcc_aigis_sig_strict=1 ")
endif()
string(STRIP "${PQC_CONF_PARAMETERS_TEXT}" PQC_CONF_PARAMETERS_TEXT)
set(PQC_CONF_NGCC_FLEXTREE_STRICT ${PQC_NGCC_FLEXTREE_STRICT})
set(PQC_CONF_NGCC_AIGIS_SIG_STRICT ${PQC_NGCC_AIGIS_SIG_STRICT})
set(PQC_CONF_BUILD_SHARED ${PQC_SHLIB})
set(PQC_CONF_BUILD_STATIC ${PQC_STLIB})
