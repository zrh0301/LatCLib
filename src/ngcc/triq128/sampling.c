/* Adapted from TriQ-KEM-128 (kem-37) and TriQ-KEX-128 (kex-09),
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043. Shared mathematics;
 * each submitted hash and stream suite retains its own byte conventions. */
/* First-valid selection preserves both submitted streams and vectors. Secret
 * supports use eight fixed blocks; bounded-density sampling uses all 256
 * submitted attempts. Exhaustion reports failure, never an invalid vector. */
#include "internal.h"
#include <string.h>

static uint32_t eq(uint32_t a,uint32_t b)
{uint32_t x=a^b;return 1u^((x|(0u-x))>>31);}
static void write_support(uint64_t *v,const uint32_t *support,unsigned weight)
{
    for(unsigned i=0;i<VEC_N_SIZE_64;++i) {
        uint64_t word=0;
        for(unsigned j=0;j<weight;++j)
            word|=(UINT64_C(1)<<(support[j]&63))&(UINT64_C(0)-eq(i,support[j]>>6));
        v[i]=word;
    }
}
static void select_position(pqc_triq128_xof *selected,const pqc_triq128_xof *current,uint32_t take)
{
    uint64_t mask=UINT64_C(0)-take;
    selected->offset=(selected->offset&~mask)|(current->offset&mask);
    selected->cached=(selected->cached&~(uint32_t)mask)|(current->cached&(uint32_t)mask);
}
int pqc_triq128_sample_secret(pqc_triq128_xof *ctx,uint64_t *v,unsigned weight)
{
    uint32_t support[PARAM_OMEGA_MAX]={0},count=0,found=0;
    uint8_t bytes[3*PARAM_OMEGA_MAX];
    pqc_triq128_xof current=*ctx,selected=*ctx;int rc=-1;
    if(weight==0||weight>PARAM_OMEGA_MAX)return -1;
    for(unsigned block=0;block<8;++block) {
        if(pqc_triq128_xof_bytes(&current,bytes,3*weight))goto cleanup;
        for(unsigned j=0;j<weight;++j) {
            uint32_t value=((uint32_t)bytes[3*j]<<16)|((uint32_t)bytes[3*j+1]<<8)|bytes[3*j+2];
            uint32_t valid=(uint32_t)(value<UTILS_REJECTION_THRESHOLD);
            uint32_t quotient=(uint32_t)(((uint64_t)value*PARAM_N_MU)>>32);
            uint32_t position=value-quotient*PARAM_N;
            position-=PARAM_N&(0u-(uint32_t)(position>=PARAM_N));
            uint32_t duplicate=0;
            for(unsigned k=0;k<weight;++k)duplicate|=eq(support[k],position)&(uint32_t)(k<count);
            uint32_t take=valid&(duplicate^1u)&(uint32_t)(count<weight);
            for(unsigned k=0;k<weight;++k) {
                uint32_t mask=0u-(take&eq(k,count));
                support[k]=(support[k]&~mask)|(position&mask);
            }
            count+=take;
        }
        uint32_t done=eq(count,weight),take=done&(found^1u);
        select_position(&selected,&current,take);found|=done;
    }
    if(!found)goto cleanup;
    write_support(v,support,weight);*ctx=selected;rc=0;
cleanup:
    pqc_secure_clear(support,sizeof(support));pqc_secure_clear(bytes,sizeof(bytes));
    pqc_secure_clear(&current,sizeof(current));pqc_secure_clear(&selected,sizeof(selected));return rc;
}

static int support_fixed(pqc_triq128_xof *ctx,uint32_t *support,unsigned weight)
{
    uint8_t bytes[4*PARAM_OMEGA_MAX];
    if(pqc_triq128_xof_bytes(ctx,bytes,4*weight)) {
        pqc_secure_clear(bytes,sizeof(bytes));return -1;
    }
    for(unsigned i=0;i<weight;++i) {
        uint32_t x=(uint32_t)bytes[4*i]|((uint32_t)bytes[4*i+1]<<8)|((uint32_t)bytes[4*i+2]<<16)|((uint32_t)bytes[4*i+3]<<24);
        support[i]=i+(uint32_t)(((uint64_t)x*(PARAM_N-i))>>32);
    }
    for(unsigned i=weight-1;i-->0;) {
        uint32_t found=0;
        for(unsigned j=i+1;j<weight;++j)found|=eq(support[j],support[i]);
        uint32_t mask=0u-found;support[i]=(support[i]&~mask)|(i&mask);
    }
    pqc_secure_clear(bytes,sizeof(bytes));return 0;
}
int pqc_triq128_sample_fixed(pqc_triq128_xof *ctx,uint64_t *v,unsigned weight)
{
    uint32_t support[PARAM_OMEGA_MAX];
    if(!weight||weight>PARAM_OMEGA_MAX)return -1;
    int rc=support_fixed(ctx,support,weight);
    if(!rc)write_support(v,support,weight);
    pqc_secure_clear(support,sizeof(support));return rc;
}
static uint32_t bounded_density(const uint32_t *support,unsigned weight)
{
    uint32_t reject=0;
    for(unsigned i=0;i<weight;++i) {
        uint32_t count=0;
        for(unsigned j=0;j<weight;++j) {
            uint32_t distance=support[j]-support[i];
            distance+=PARAM_N&(0u-(uint32_t)(support[j]<support[i]));
            count+=(uint32_t)(distance<PARAM_BD_L);
        }
        reject|=(uint32_t)(count>PARAM_BD_GAMMA);
    }
    return reject;
}
int pqc_triq128_sample_bd(pqc_triq128_xof *ctx,uint64_t *v,unsigned weight)
{
    uint32_t support[PARAM_OMEGA_MAX],chosen[PARAM_OMEGA_MAX]={0},found=0;
    pqc_triq128_xof current=*ctx,selected=*ctx;int rc=-1;
    if(!weight||weight>PARAM_OMEGA_MAX)return -1;
    for(unsigned i=0;i<PARAM_BD_N_MAX;++i) {
        if(support_fixed(&current,support,weight))goto cleanup;
        uint32_t accept=bounded_density(support,weight)^1u,take=accept&(found^1u),mask=0u-take;
        for(unsigned j=0;j<weight;++j)chosen[j]=(chosen[j]&~mask)|(support[j]&mask);
        select_position(&selected,&current,take);found|=accept;
    }
    if(!found)goto cleanup;
    write_support(v,chosen,weight);*ctx=selected;rc=0;
cleanup:
    pqc_secure_clear(support,sizeof(support));pqc_secure_clear(chosen,sizeof(chosen));
    pqc_secure_clear(&current,sizeof(current));pqc_secure_clear(&selected,sizeof(selected));return rc;
}
