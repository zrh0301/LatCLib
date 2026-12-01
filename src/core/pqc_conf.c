#include "core/pqc_conf.h"

#include <stdio.h>

const char *pqc_conf_version(void) {
    return PQC_CONF_VERSION_STRING;
}

void pqc_conf_print(void) {
    printf("pqc %s\n", PQC_CONF_VERSION_STRING);
    printf("  architecture: %s\n", PQC_CONF_ARCH);
    printf("  backend:      %s\n", PQC_CONF_BACKEND);
    printf("  gf backend:   %s\n", PQC_CONF_GF_BACKEND);
    printf("  aes backend:  %s\n", PQC_CONF_AES_BACKEND);
    printf("  libraries:    %s%s\n",
           PQC_CONF_BUILD_SHARED ? "shared " : "",
           PQC_CONF_BUILD_STATIC ? "static" : "");
    printf("  modules:      %s\n", PQC_CONF_MODULES_TEXT);
    printf("  params:       %s\n", PQC_CONF_PARAMETERS_TEXT);
}
