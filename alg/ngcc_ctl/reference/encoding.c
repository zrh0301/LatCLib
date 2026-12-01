#define Q 257
#define N 512
#define LOGN 9
#define LVLBYTES 16
#include "ctl.h"
#include "inner.h"
#define XCAT_(x,y) x ## y
#define XCAT(x,y) XCAT_(x,y)
#define Zn(x) XCAT(pqc_ctl_ref_257_512_,x)
#define ZN(x) XCAT(CTL_257_512_,x)
static size_t
get_privkey_length(const Zn(private_key) *sk, int short_format)
{
	if (short_format) {
		return 1 + sizeof(sk->seed) + pqc_ctl_ref_trim_i8_encode(
			NULL, 0, NULL, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
	} else {
		return 1 + sizeof(sk->seed) + sizeof(sk->rr)
			+ pqc_ctl_ref_trim_i8_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_fg_bits[LOGN])
			+ pqc_ctl_ref_trim_i8_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_fg_bits[LOGN])
#if Q == 3329
			+ pqc_ctl_ref_trim_i16_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_FG_bits[LOGN])
			+ pqc_ctl_ref_trim_i16_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_FG_bits[LOGN])
#else
			+ pqc_ctl_ref_trim_i8_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_FG_bits[LOGN])
			+ pqc_ctl_ref_trim_i8_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_FG_bits[LOGN])
#endif
			+ pqc_ctl_ref_trim_i32_encode(NULL, 0,
				NULL, LOGN, pqc_ctl_ref_max_w_bits[LOGN])
			+ XCAT(pqc_ctl_ref_encode_, Q)(NULL, 0, NULL, LOGN);
	}
}

/* see ctl.h */
size_t
Zn(encode_private_key)(void *out, size_t max_out_len,
	const Zn(private_key) *sk, int short_format)
{
	uint8_t *buf;
	size_t len, off, out_len;

	out_len = get_privkey_length(sk, short_format);
	if (out == NULL) {
		return out_len;
	}
	if (max_out_len < out_len) {
		return 0;
	}
	buf = out;
	if (short_format) {
		buf[0] = ZN(TAG_PRIVKEY_SHORT);
		memmove(&buf[1], sk->seed, sizeof sk->seed);
		off = 1 + sizeof sk->seed;
#if Q == 3329
		len = pqc_ctl_ref_trim_i16_encode(buf + off, out_len - off,
			sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#else
		len = pqc_ctl_ref_trim_i8_encode(buf + off, out_len - off,
			sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#endif
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
		return off;
	} else {
		buf[0] = ZN(TAG_PRIVKEY_LONG);
		memmove(&buf[1], sk->seed, sizeof sk->seed);
		off = 1 + sizeof sk->seed;
		memmove(&buf[off], sk->rr, sizeof sk->rr);
		off += sizeof sk->rr;
		len = pqc_ctl_ref_trim_i8_encode(buf + off, out_len - off,
			sk->f, LOGN, pqc_ctl_ref_max_fg_bits[LOGN]);
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
		len = pqc_ctl_ref_trim_i8_encode(buf + off, out_len - off,
			sk->g, LOGN, pqc_ctl_ref_max_fg_bits[LOGN]);
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
 #if Q == 3329
		len = pqc_ctl_ref_trim_i16_encode(buf + off, out_len - off,
			sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#else
		len = pqc_ctl_ref_trim_i8_encode(buf + off, out_len - off,
			sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#endif
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
#if Q == 3329
		len = pqc_ctl_ref_trim_i16_encode(buf + off, out_len - off,
			sk->G, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#else
		len = pqc_ctl_ref_trim_i8_encode(buf + off, out_len - off,
			sk->G, LOGN, pqc_ctl_ref_max_FG_bits[LOGN]);
#endif
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
		len = pqc_ctl_ref_trim_i32_encode(buf + off, out_len - off,
			sk->w, LOGN, pqc_ctl_ref_max_w_bits[LOGN]);
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
		len = XCAT(pqc_ctl_ref_encode_, Q)(buf + off, out_len - off,
			sk->h, LOGN);
		if (len == 0) {
			/* This should never happen in practice. */
			return 0;
		}
		off += len;
		return off;
	}
}

/* see ctl.h */
size_t
Zn(decode_private_key)(Zn(private_key) *sk, const void *in, size_t max_in_len,
	void *tmp, size_t tmp_len)
{
	const uint8_t *buf;
	size_t off, len;
	(void)tmp;(void)tmp_len;

	if (in == NULL || max_in_len == 0) {
		return 0;
	}
	buf = in;
	switch (buf[0]) {
	case ZN(TAG_PRIVKEY_LONG):
		if (max_in_len < get_privkey_length(sk, 0)) {
			return 0;
		}
		memmove(sk->seed, buf + 1, sizeof sk->seed);
		off = 1 + sizeof sk->seed;
		memmove(sk->rr, buf + off, sizeof sk->rr);
		off += sizeof sk->rr;
		len = pqc_ctl_ref_trim_i8_decode(sk->f, LOGN, pqc_ctl_ref_max_fg_bits[LOGN],
			buf + off, max_in_len - off);
		if (len == 0) {
			return 0;
		}
		off += len;
		len = pqc_ctl_ref_trim_i8_decode(sk->g, LOGN, pqc_ctl_ref_max_fg_bits[LOGN],
			buf + off, max_in_len - off);
		if (len == 0) {
			return 0;
		}
		off += len;
#if Q == 3329
		len = pqc_ctl_ref_trim_i16_decode(sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN],
			buf + off, max_in_len - off);
#else
		len = pqc_ctl_ref_trim_i8_decode(sk->F, LOGN, pqc_ctl_ref_max_FG_bits[LOGN],
			buf + off, max_in_len - off);
#endif
		if (len == 0) {
			return 0;
		}
		off += len;
#if Q == 3329
		len = pqc_ctl_ref_trim_i16_decode(sk->G, LOGN, pqc_ctl_ref_max_FG_bits[LOGN],
			buf + off, max_in_len - off);
#else
		len = pqc_ctl_ref_trim_i8_decode(sk->G, LOGN, pqc_ctl_ref_max_FG_bits[LOGN],
			buf + off, max_in_len - off);
#endif
		if (len == 0) {
			return 0;
		}
		off += len;
		len = pqc_ctl_ref_trim_i32_decode(sk->w, LOGN, pqc_ctl_ref_max_w_bits[LOGN],
			buf + off, max_in_len - off);
		if (len == 0) {
			return 0;
		}
		off += len;
		len = XCAT(pqc_ctl_ref_decode_, Q)(sk->h, LOGN,
			buf + off, max_in_len - off);
		if (len == 0) {
			return 0;
		}
		off += len;
		return off;
	default:
		return 0;
	}
}

/* see ctl.h */
size_t
Zn(encode_public_key)(void *out, size_t max_out_len, const Zn(public_key) *pk)
{
	uint8_t *buf;
	size_t out_len, len;

	out_len = 1 + XCAT(pqc_ctl_ref_encode_, Q)(NULL, 0, NULL, LOGN);
	if (out == NULL) {
		return out_len;
	}
	if (max_out_len < out_len) {
		return 0;
	}
	buf = out;
	buf[0] = ZN(TAG_PUBKEY);
	len = XCAT(pqc_ctl_ref_encode_, Q)(buf + 1, max_out_len - 1, pk->h, LOGN);
	if (len == 0) {
		return 0;
	}
	return 1 + len;
}

/* see ctl.h */
size_t
Zn(decode_public_key)(Zn(public_key) *pk, const void *in, size_t max_in_len)
{
	const uint8_t *buf;
	size_t len;

	if (max_in_len == 0) {
		return 0;
	}
	buf = in;
	if (buf[0] != ZN(TAG_PUBKEY)) {
		return 0;
	}
	len = XCAT(pqc_ctl_ref_decode_, Q)(pk->h, LOGN, buf + 1, max_in_len - 1);
	if (len == 0) {
		return 0;
	}
	return 1 + len;
}

/* see ctl.h */
size_t
Zn(encode_ciphertext)(void *out, size_t max_out_len, const Zn(ciphertext) *ct)
{
	uint8_t *buf;
	size_t out_len, len, off;

	out_len = 1 + XCAT(pqc_ctl_ref_encode_ciphertext_, Q)(NULL, 0, NULL, LOGN)
		+ sizeof ct->c2;
	if (out == NULL) {
		return out_len;
	}
	if (max_out_len < out_len) {
		return 0;
	}
	buf = out;
	buf[0] = ZN(TAG_CIPHERTEXT);
	off = 1;
	len = XCAT(pqc_ctl_ref_encode_ciphertext_, Q)(
		buf + off, max_out_len - off, ct->c, LOGN);
	if (len == 0) {
		return 0;
	}
	off += len;
	memcpy(buf + off, ct->c2, sizeof ct->c2);
	off += sizeof ct->c2;
	return off;
}

/* see ctl.h */
size_t
Zn(decode_ciphertext)(Zn(ciphertext) *ct, const void *in, size_t max_in_len)
{
	const uint8_t *buf;
	size_t off, len;

	if (max_in_len < 1) {
		return 0;
	}
	buf = in;
	if (buf[0] != ZN(TAG_CIPHERTEXT)) {
		return 0;
	}
	off = 1;
	len = XCAT(pqc_ctl_ref_decode_ciphertext_, Q)(
		ct->c, LOGN, buf + off, max_in_len - off);
	if (len == 0) {
		return 0;
	}
	off += len;
	if (max_in_len - off < sizeof ct->c2) {
		return 0;
	}
	memcpy(ct->c2, buf + off, sizeof ct->c2);
	off += sizeof ct->c2;
	return off;
}

