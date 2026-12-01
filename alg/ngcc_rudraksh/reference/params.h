/* Adapted from Rudraksh2 NGCC kem-34, reference lwekem128,
 * ngcc-harness 12facd9ffd2909f546b04cef427d425f5d615043.
 * Submitted q=3329, n=64, rank=9, Minal beta=220 profile. */
#ifndef PARAMS_H
#define PARAMS_H

#ifndef KEM_L
#define KEM_L 9 
#endif

#define KEM_NAMESPACE(s) pqc_rudraksh_ref_##s

#define KEM_N 64
#define KEM_Q 3329

#define LOG2Q (12)
#define LOG2P (12)
#define LOG2T (6)

#define KEM_Q_2 (1664)				
#define KEM_Q_DENOM (20159)		
#define KEM_32_LOG2T (33554432) 
#define LOG2T_BITMASK (0x3f)	
#define LOG2P_BITMASK (0xfff) 
#define KEM_Q_232 (1290168)		
#define KEM_Q_230 (322542)		
#define KEM_Q_INV (3327)			
#define RLOG (18)							
#define RMASK (0x3ffff)				
#define INV_2_Q (2807)				

#define MONT (2285)		
#define MONT_2 (1674) 

#define ROOT_OF_UNITY (33)

#define KEM_ETA 2

#define KEM_SYMBYTES 16 
#define KEM_SSBYTES 16	

#define KEM_POLYBYTES (KEM_N * LOG2Q) / 8
#define KEM_POLYVECBYTES (KEM_L * KEM_POLYBYTES)

#define KEM_POLYCOMPRESSEDBYTES (KEM_N * LOG2T) / 8
#define KEM_POLYVECCOMPRESSEDBYTES (KEM_L * KEM_N * LOG2P) / 8

#define KEM_INDCPA_MSGBYTES KEM_SYMBYTES
#define KEM_INDCPA_PUBLICKEYBYTES (KEM_POLYVECBYTES + KEM_SYMBYTES)
#define KEM_INDCPA_SECRETKEYBYTES (KEM_POLYVECBYTES)
#define KEM_INDCPA_BYTES (KEM_POLYVECCOMPRESSEDBYTES + KEM_POLYCOMPRESSEDBYTES)

#define KEM_PUBLICKEYBYTES (KEM_INDCPA_PUBLICKEYBYTES)
#define KEM_SECRETKEYBYTES                                                    \
	(KEM_INDCPA_SECRETKEYBYTES + KEM_INDCPA_PUBLICKEYBYTES                      \
	 + 2 * KEM_SYMBYTES) 
#define KEM_CIPHERTEXTBYTES KEM_INDCPA_BYTES

#endif
