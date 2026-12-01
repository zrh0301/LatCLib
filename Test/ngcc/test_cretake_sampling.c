#include "../../src/ngcc/plac512star/pke.h"
#include "../../src/ngcc/plac512star/fft.h"
#include "../test_tempfile.h"
#include "test_kat_digest.h"
#include "cretake_fft_vector.h"
static unsigned work;
int __real_pqc_plac_fft_within_bound_int16(const int16_t*,int32_t);
int __wrap_pqc_plac_fft_within_bound_int16(const int16_t *p,int32_t n)
{++work;return __real_pqc_plac_fft_within_bound_int16(p,n);}
int main(void)
{
    (void)pqc_test_normalize_crlf;if(pqc_test_sha256_selftest())return 1;
    int16_t pattern[1024]={0};
    if(!__real_pqc_plac_fft_within_bound_int16(pattern,4096))return 1;
    pattern[0]=1;
    if(!__real_pqc_plac_fft_within_bound_int16(pattern,4096))return 1;
    for(unsigned i=0;i<1024;++i)pattern[i]=1;
    if(__real_pqc_plac_fft_within_bound_int16(pattern,4096))return 1;
    for(unsigned i=0;i<1024;++i)pattern[i]=-1;
    if(__real_pqc_plac_fft_within_bound_int16(pattern,4096))return 1;
    for(unsigned i=0;i<1024;++i)pattern[i]=(i&1)?1:-1;
    if(__real_pqc_plac_fft_within_bound_int16(pattern,4096))return 1;
    if(__real_pqc_plac_fft_within_bound_int16(cretake_fft_overflow_vector,4096))return 1;
    FILE *f=pqc_test_tmpfile();if(!f)return 1;
    for(unsigned trial=0;trial<16;++trial){
        polarlac_polyvec a,b;uint8_t seed[64],nonce;for(unsigned i=0;i<64;++i)seed[i]=(uint8_t)(i+17*trial);
        work=0;if(pqc_plac_sample_screened_pair(&a,&b,seed,&nonce)||work!=256)return 1;
        fprintf(f,"Count = %u\nNonce = %u\nPolys = ",trial,nonce);
        for(unsigned slot=0;slot<4;++slot)for(unsigned i=0;i<1024;++i){
            uint16_t v=(uint16_t)(slot<2?a.vec[slot].coeffs[i]:b.vec[slot-2].coeffs[i]);fprintf(f,"%02X%02X",v&255,v>>8);
        }
        fputc('\n',f);
    }
    char digest[65];int rc=pqc_test_kat_digest(f,0,digest);
    if(fclose(f))return 1;
    if(rc||strcmp(digest,"a0bb6688cece9290951a7623c7c33fc25542259bd4df9fd039897aa1005d2217")){fprintf(stderr,"sampler digest %s\n",digest);return 1;}
    f=pqc_test_tmpfile();if(!f)return 1;
    for(unsigned x=0;x<769;++x)fprintf(f,"%u = %lld\n",x,(long long)pqc_plac_llr((int16_t)x));
    rc=pqc_test_kat_digest(f,0,digest);if(fclose(f))return 1;
    if(rc||strcmp(digest,"ccd638be7c5f045b485ff0e0f260f09706534b4b2bc7c09053fa6cf4b7a9b0f5")){fprintf(stderr,"LLR digest %s\n",digest);return 1;}
    puts("CreTAKE: FFT numeric regression, 16 independent sampler records, 256 fixed candidates each, all 769 exact oblivious LLR values passed");return 0;
}
