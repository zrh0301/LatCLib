/* Shared arithmetic derived from the DTRU-Light submission in ngcc-harness
 * 12facd9ffd2909f546b04cef427d425f5d615043. The submission carried an ICCS
 * no-warranty notice and no separate permissive candidate license. Protocol,
 * sampling, coding and serialization remain in their algorithm modules. */
#include "poly/ring769.h"
#define fqmul pqc_q769_fqmul
#define montgomery_reduce pqc_q769_montgomery_reduce
#define barrett_reduce pqc_q769_barrett_reduce
#define fqinv pqc_q769_inverse

int16_t pqc_q769_inverse(int16_t a)
{
    int16_t t=1;
    a=fqmul(pqc_q769_canonical(a),19);
    for(unsigned exponent=767;exponent;exponent>>=1) {
        if(exponent&1) t=fqmul(t,a);
        a=fqmul(a,a);
    }
    return t;
}
const int16_t pqc_q769_zetas[128] = {
  171, 605, 688, 361, 583, 3, 250, 120, 640, 461, 223, 753, 626, 362, 432, 638, 694, 733, 76, 98, 203, 282, 430, 514, 178, 270, 199, 34, 400, 192, 620, 759, 689, 423, 645, 2, 114, 147, 715, 497, 600, 288, 161, 754, 683, 51, 405, 502, 170, 543, 648, 188, 719, 745, 307, 578, 263, 157, 523, 128, 375, 180, 389, 279, 428, 390, 202, 220, 236, 21, 212, 71, 635, 151, 23, 657, 537, 227, 717, 621, 244, 517, 532, 686, 652, 436, 703, 522, 477, 352, 624, 238, 493, 575, 495, 699, 209, 654, 670, 14, 29, 260, 391, 403, 355, 478, 358, 664, 167, 357, 528, 438, 421, 725, 691, 547, 419, 601, 611, 201, 303, 330, 585, 127, 318, 491, 416, 415
};

const int16_t pqc_q769_zetas_inv[128] = {
  354, 353, 278, 451, 642, 184, 439, 466, 568, 158, 168, 350, 222, 78, 44, 348, 331, 241, 412, 602, 105, 411, 291, 414, 366, 378, 509, 740, 755, 99, 115, 560, 70, 274, 194, 276, 531, 145, 417, 292, 247, 66, 333, 117, 83, 237, 252, 525, 148, 52, 542, 232, 112, 746, 618, 134, 698, 557, 748, 533, 549, 567, 379, 341, 490, 380, 589, 394, 641, 246, 612, 506, 191, 462, 24, 50, 581, 121, 226, 599, 267, 364, 718, 86, 15, 608, 481, 169, 272, 54, 622, 655, 767, 124, 346, 80, 10, 149, 577, 369, 735, 570, 499, 591, 255, 339, 487, 566, 671, 693, 36, 75, 131, 337, 407, 143, 16, 546, 308, 129, 649, 519, 766, 186, 408, 81, 164, 655
};

/* PolarLAC-512-Star uses the same roots with a different public ordering.
 * Low seven bits select the existing table; bit seven negates the root. */
static const uint8_t plac_root_map[128] = {
0,1,2,3,132,133,134,135,9,136,11,138,141,12,143,14,
146,147,145,16,22,23,21,148,155,26,24,25,31,158,156,157,
37,164,39,166,163,34,32,33,172,173,174,175,42,43,41,168,
183,54,52,53,176,177,178,179,62,63,61,188,185,56,187,58,
202,203,201,72,78,79,77,204,199,70,68,69,192,193,194,195,
89,216,91,218,221,92,223,94,212,213,214,215,82,83,81,208,
239,110,108,109,232,233,234,235,97,224,99,226,229,100,231,102,
252,253,254,255,122,123,121,248,243,114,112,113,119,246,244,245
};
int16_t pqc_q769_zetas1024(unsigned index)
{
    unsigned v=plac_root_map[index];
    int16_t z=pqc_q769_zetas[v&127];
    return (int16_t)((v&128)?769-z:z);
}
static void q769_forward(int16_t *a,unsigned n,unsigned minimum,int plac)
{
    unsigned k=1;
    for(unsigned len=n/2;len>=minimum;len>>=1) {
        for(unsigned start=0;start<n;start+=2*len) {
            int16_t z=plac?pqc_q769_zetas1024(k++):pqc_q769_zetas[k++];
            for(unsigned j=start;j<start+len;++j) {
                int16_t t=fqmul(z,a[j+len]);
                a[j+len]=(int16_t)(a[j]-t);a[j]=(int16_t)(a[j]+t);
            }
        }
    }
}

void pqc_q769_ntt1024_raw(int16_t a[1024]) { q769_forward(a,1024,8,1); }
void pqc_q769_ntt1024(int16_t a[1024])
{
    for(unsigned i=0;i<1024;++i)a[i]=pqc_q769_canonical(a[i]);
    pqc_q769_ntt1024_raw(a);
}
void pqc_q769_invntt1024(int16_t a[1024])
{
    for(unsigned i=0;i<1024;++i)a[i]=pqc_q769_canonical(a[i]);
    unsigned k=127;
    for(unsigned len=8;len<=512;len<<=1) {
        for(unsigned start=0;start<1024;start+=2*len) {
            int16_t z=(int16_t)(769-pqc_q769_zetas1024(k--));
            for(unsigned j=start;j<start+len;++j) {
                int16_t t=a[j];
                a[j]=pqc_q769_canonical((int16_t)(t+a[j+len]));
                a[j+len]=fqmul(z,(int16_t)(t-a[j+len]));
            }
        }
    }
    for(unsigned i=0;i<1024;++i)a[i]=pqc_q769_canonical(fqmul(a[i],655));
}
void pqc_q769_basemul8(int16_t out[8],const int16_t left[8],const int16_t right[8],int16_t root)
{
    int16_t a[8],b[8];int32_t c[8]={0};
    for(unsigned i=0;i<8;++i){a[i]=pqc_q769_canonical(left[i]);b[i]=pqc_q769_canonical(right[i]);}
    root=pqc_q769_canonical(root);
    for(unsigned i=0;i<8;++i)for(unsigned j=0;j<8;++j){
        int16_t t=fqmul(a[i],b[j]);
        if(i+j>=8)t=fqmul(t,root); /* public loop indices */
        c[(i+j)&7]+=t;
    }
    for(unsigned i=0;i<8;++i)out[i]=pqc_q769_canonical((int16_t)c[i]);
}

void pqc_q769_ntt(int16_t a[PQC_Q769_N])
{
  for (unsigned i=0;i<PQC_Q769_N;++i) a[i]=pqc_q769_canonical(a[i]);
  q769_forward(a,PQC_Q769_N,4,0);
}

void pqc_q769_invntt(int16_t a[PQC_Q769_N])
{
  for (unsigned i=0;i<PQC_Q769_N;++i) a[i]=pqc_q769_canonical(a[i]);
  unsigned int start, len, j, k = 0;
  int16_t t, zeta;

  for (len = 4; len <= 32; len <<= 1)
  {
    for (start = 0; start < PQC_Q769_N; start = j + len)
    {
      zeta = pqc_q769_zetas_inv[k++];
      for (j = start; j < start + len; ++j)
      {
        t = a[j];
        a[j] = (t + a[j + len]);
        a[j + len] = (t - a[j + len]);
        a[j + len] = fqmul(zeta, a[j + len]);
      }
    }
  }

  len = 64;
  for (start = 0; start < PQC_Q769_N; start = j + len)
  {
    zeta = pqc_q769_zetas_inv[k++];
    for (j = start; j < start + len; ++j)
    {
      t = a[j];
      a[j] = barrett_reduce(t + a[j + len]);
      a[j + len] = fqmul(zeta, t - a[j + len]);
    }
  }

  for (len = 128; len <= PQC_Q769_N / 2; len <<= 1)
  {
    for (start = 0; start < PQC_Q769_N; start = j + len)
    {
      zeta = pqc_q769_zetas_inv[k++];
      for (j = start; j < start + len; ++j)
      {
        t = a[j];
        a[j] = (t + a[j + len]);
        a[j + len] = (t - a[j + len]);
        a[j + len] = fqmul(zeta, a[j + len]);
      }
    }
  }

  for (j = 0; j < PQC_Q769_N; ++j)
  {
    a[j] = fqmul(a[j], pqc_q769_zetas_inv[127]);
  }
}

#define CALC_D(a, b, x, y, d) (fqmul((a[x] + a[y]), (b[x] + b[y])) - d[x] - d[y])

void pqc_q769_basemul(int16_t c[4], const int16_t left[4], const int16_t right[4], int16_t zeta)
{
  int16_t a[4],b[4];
  for(unsigned i=0;i<4;++i) { a[i]=pqc_q769_canonical(left[i]); b[i]=pqc_q769_canonical(right[i]); }
  zeta=pqc_q769_canonical(zeta);
  int16_t d[4];
  for (int i = 0; i < 4; i++)
    d[i] = fqmul(a[i], b[i]);

  c[0] = barrett_reduce(d[0] + fqmul((CALC_D(a, b, 1, 3, d) + d[2]), zeta));
  c[1] = barrett_reduce(CALC_D(a, b, 0, 1, d) + fqmul(CALC_D(a, b, 2, 3, d), zeta));
  c[2] = barrett_reduce(CALC_D(a, b, 0, 2, d) + d[1] + fqmul(d[3], zeta));
  c[3] = barrett_reduce(CALC_D(a, b, 0, 3, d) + CALC_D(a, b, 1, 2, d));
}

int pqc_q769_baseinv(int16_t r[4], const int16_t input[4], int16_t zeta)
{
    int16_t a[4];
    for(unsigned i=0;i<4;++i) a[i]=pqc_q769_canonical(input[i]);
    zeta=pqc_q769_canonical(zeta);
	int16_t t0, t1, t2, t3;
	
	t0 = montgomery_reduce((int32_t)a[2]*a[2] - 2*(int32_t)a[1]*a[3]);                     // R^-1
	t1 = montgomery_reduce((int32_t)a[3]*a[3]);                                            // R^-1
	t0 = montgomery_reduce((int32_t)a[0]*a[0] + (int32_t)t0*zeta);                         // R^-1
	t1 = montgomery_reduce((int32_t)a[1]*a[1] + (int32_t)t1*zeta - 2*(int32_t)a[0]*a[2]);  // R^-1
	t2 = montgomery_reduce((int32_t)t1*zeta);                                              // R^-1
	
	t3 = montgomery_reduce((int32_t)t0*t0 - (int32_t)t1*t2);  // R^-3

	if (t3 == 0) return 1;

	r[0] = montgomery_reduce((int32_t)a[0]*t0 + (int32_t)a[2]*t2); // R^-2
	r[1] = montgomery_reduce((int32_t)a[3]*t2 + (int32_t)a[1]*t0); // R^-2
	r[2] = montgomery_reduce((int32_t)a[2]*t0 + (int32_t)a[0]*t1); // R^-2
	r[3] = montgomery_reduce((int32_t)a[1]*t1 + (int32_t)a[3]*t0); // R^-2

	t3 = fqinv(t3); // R^3

	r[0] =  montgomery_reduce((int32_t)r[0]*t3); // R^0
	r[1] = -montgomery_reduce((int32_t)r[1]*t3); // R^0
	r[2] =  montgomery_reduce((int32_t)r[2]*t3); // R^0
	r[3] = -montgomery_reduce((int32_t)r[3]*t3); // R^0

	return 0;
}
