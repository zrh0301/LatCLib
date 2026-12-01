/* Only Galas-160F is exposed; S/F key reuse is outside this module. */
#include "instances.h"
static const galas_paramset_t selected={{160,20,8,144,8,8,12,4096,40,40,5964},GALAS_160F};
const galas_paramset_t* galas_get_paramset(galas_instance_id_t id) {
    return id==GALAS_160F?&selected:NULL;
}
