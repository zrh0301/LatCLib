/* Immutable auxiliary context for the selected Galas160F VOLE check. */
#include "bf.h"
static const gf_ctx ctx64={64,64,8,1,{UINT64_C(0x1b),1}};
const gf_ctx* bf_ctx_64(void){return &ctx64;}
