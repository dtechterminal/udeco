/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>

/* ---- AES-128 ---- */
static uint8_t S[256], I[256]; static uint32_t Te[256], Td[256];        /* tables: one round of a column in four look-ups. Little endian */
typedef struct { uint32_t v; } __attribute__((packed, may_alias)) un;
static uint8_t xt(uint8_t x) { return x << 1 ^ (x >> 7) * 0x1b; }
static uint32_t rot(uint32_t v, int n) { return v << n | v >> (32 - n); }
static void tables(void)
{
	uint8_t p = 1, q = 1;
	if (S[0]) return;
	do {
		p ^= xt(p);
		q ^= q << 1; q ^= q << 2; q ^= q << 4; if (q & 0x80) q ^= 9;
		uint8_t x = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4) ^ 0x63;
		S[p] = x; I[x] = p;
	} while (p != 1);
	S[0] = 0x63; I[0x63] = 0;
	for (int i = 0; i < 256; i++) {
		uint8_t s = S[i], a = xt(s), b = I[i], b2 = xt(b), b4 = xt(b2), b8 = xt(b4);
		Te[i] = a | s << 8 | s << 16 | (uint32_t)(a ^ s) << 24;
		Td[i] = (b8 ^ b4 ^ b2) | (b8 ^ b) << 8 | (b8 ^ b4 ^ b) << 16 | (uint32_t)(b8 ^ b2 ^ b) << 24;
	}
}
static void expand(const uint8_t k[16], uint8_t w[176])
{
	uint8_t rc = 1;
	tables(); memcpy(w, k, 16);
	for (int i = 16; i < 176; i += 4) {
		uint8_t t[4]; memcpy(t, w + i - 4, 4);
		if (!(i & 15)) { uint8_t z = t[0]; t[0] = S[t[1]] ^ rc; t[1] = S[t[2]]; t[2] = S[t[3]]; t[3] = S[z]; rc = xt(rc); }
		for (int j = 0; j < 4; j++) w[i + j] = w[i + j - 16] ^ t[j];
	}
}
static void ark(uint8_t *s, const uint8_t *k) { for (int i = 0; i < 16; i += 4) ((un *)(s + i))->v ^= ((const un *)(k + i))->v; }
static void enc(const uint8_t w[176], const uint8_t in[16], uint8_t out[16])
{
	const un *k = (const un *)w, *p = (const un *)in; un *o = (un *)out;
	uint32_t a = p[0].v ^ k[0].v, b = p[1].v ^ k[1].v, c = p[2].v ^ k[2].v, d = p[3].v ^ k[3].v, x, y, z;
#define C(a, b, c, d) (Te[(a) & 255] ^ rot(Te[(b) >> 8 & 255], 8) ^ rot(Te[(c) >> 16 & 255], 16) ^ rot(Te[(d) >> 24], 24))
#define L(a, b, c, d) (S[(a) & 255] | S[(b) >> 8 & 255] << 8 | S[(c) >> 16 & 255] << 16 | (uint32_t)S[(d) >> 24] << 24)
	for (int r = 1; r < 10; r++) { k += 4; x = C(a, b, c, d) ^ k[0].v; y = C(b, c, d, a) ^ k[1].v; z = C(c, d, a, b) ^ k[2].v; d = C(d, a, b, c) ^ k[3].v; a = x; b = y; c = z; }
	k += 4; x = L(a, b, c, d) ^ k[0].v; y = L(b, c, d, a) ^ k[1].v; z = L(c, d, a, b) ^ k[2].v; d = L(d, a, b, c) ^ k[3].v;
	o[0].v = x; o[1].v = y; o[2].v = z; o[3].v = d;
#undef C
#undef L
}
void aes_block(const uint8_t k[16], const uint8_t in[16], uint8_t out[16]) { uint8_t w[176]; expand(k, w); enc(w, in, out); }
static void dec(const uint8_t w[176], const uint8_t in[16], uint8_t out[16])
{
	const un *k = (const un *)w + 40, *p = (const un *)in; un *o = (un *)out;
	uint32_t a = p[0].v ^ k[0].v, b = p[1].v ^ k[1].v, c = p[2].v ^ k[2].v, d = p[3].v ^ k[3].v, x, y, z;
#define L(a, b, c, d) (I[(a) & 255] | I[(d) >> 8 & 255] << 8 | I[(c) >> 16 & 255] << 16 | (uint32_t)I[(b) >> 24] << 24)
	for (int r = 9;; r--) {
		k -= 4; x = L(a, b, c, d) ^ k[0].v; y = L(b, c, d, a) ^ k[1].v; z = L(c, d, a, b) ^ k[2].v; d = L(d, a, b, c) ^ k[3].v;
		if (!r) break;
#define M(x) (Td[S[(x) & 255]] ^ rot(Td[S[(x) >> 8 & 255]], 8) ^ rot(Td[S[(x) >> 16 & 255]], 16) ^ rot(Td[S[(x) >> 24]], 24))
		a = M(x); b = M(y); c = M(z); d = M(d);
	}
	o[0].v = x; o[1].v = y; o[2].v = z; o[3].v = d;
#undef L
#undef M
}

uint8_t aes_sub(uint8_t x) { tables(); return S[x]; }
void aes_key(const uint8_t k[16], uint8_t w[176]) { expand(k, w); }
void aes_enc(const uint8_t w[176], const uint8_t in[16], uint8_t out[16]) { enc(w, in, out); }
void aes_dec(const uint8_t w[176], const uint8_t in[16], uint8_t out[16]) { dec(w, in, out); }
int (*aes_engine)(const uint8_t *, int, const uint8_t *, uint8_t *, uint32_t);
void aes_soft(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n)
{
	uint8_t w[176], v[16], t[16]; expand(k, w); if (mode & AES_CBC) memcpy(v, iv, 16);
	for (; n >= 16; n -= 16, d += 16) {
		if (!(mode & AES_CBC)) { if (mode & AES_ENC) enc(w, d, d); else dec(w, d, d); }
		else if (mode & AES_ENC) { ark(d, v); enc(w, d, d); memcpy(v, d, 16); }
		else { memcpy(t, d, 16); dec(w, d, d); ark(d, v); memcpy(v, t, 16); }
	}
}
void aes_bulk(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n) { if (n < 256 || !aes_engine || aes_engine(k, mode, iv, d, n)) aes_soft(k, mode, iv, d, n); }

/* ---- GCM with the 16-byte nonce UniFi uses ---- */
struct gh { uint32_t t[16][4]; };       /* multiples of the hash key, first word = first bytes: four bits of input per step */
static void gh_key(struct gh *g, const uint8_t h[16])
{
	uint32_t v[4]; memset(g, 0, sizeof *g); for (int i = 0; i < 4; i++) v[i] = (uint32_t)h[4 * i] << 24 | h[4 * i + 1] << 16 | h[4 * i + 2] << 8 | h[4 * i + 3];
	for (int b = 8; b; b >>= 1) {
		memcpy(g->t[b], v, 16); uint32_t l = v[3] & 1;
		v[3] = v[3] >> 1 | v[2] << 31; v[2] = v[2] >> 1 | v[1] << 31; v[1] = v[1] >> 1 | v[0] << 31; v[0] = v[0] >> 1 ^ (l ? 0xe1000000u : 0);
	}
	for (int b = 2; b < 16; b <<= 1) for (int i = 1; i < b; i++) for (int k = 0; k < 4; k++) g->t[b + i][k] = g->t[b][k] ^ g->t[i][k];
}
static void ghash(uint8_t y[16], const struct gh *g, const uint8_t *d, size_t n)
{
	static const uint16_t red[16] = { 0, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0, 0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0 };
	while (n) {
		size_t m = n < 16 ? n : 16; uint32_t a = 0, b = 0, c = 0, e = 0;
		for (size_t i = 0; i < m; i++) y[i] ^= d[i];
		for (int i = 31; i >= 0; i--) {
			const uint32_t *t = g->t[i & 1 ? y[i >> 1] & 15 : y[i >> 1] >> 4]; uint32_t l = e & 15;
			e = (e >> 4 | c << 28) ^ t[3]; c = (c >> 4 | b << 28) ^ t[2]; b = (b >> 4 | a << 28) ^ t[1]; a = a >> 4 ^ (uint32_t)red[l] << 16 ^ t[0];
		}
		for (int i = 0; i < 4; i++) { y[i] = a >> (24 - 8 * i); y[4 + i] = b >> (24 - 8 * i); y[8 + i] = c >> (24 - 8 * i); y[12 + i] = e >> (24 - 8 * i); }
		d += m; n -= m;
	}
}
static void be64(uint8_t *p, uint64_t v) { for (int i = 7; i >= 0; i--, v >>= 8) p[i] = v; }
static void gcm(const uint8_t key[16], const uint8_t iv[16], const uint8_t *aad, size_t an, uint8_t *d, size_t n, int encrypt, uint8_t tag[16])
{
	static struct gh g; static uint8_t ks[512]; uint8_t w[176], h[16] = {0}, j[16] = {0}, c[16], l[16] = {0}, y[16] = {0};
	expand(key, w); enc(w, h, h); gh_key(&g, h);
	be64(l + 8, 128); ghash(j, &g, iv, 16); ghash(j, &g, l, 16);
	ghash(y, &g, aad, an);
	if (!encrypt) ghash(y, &g, d, n);
	memcpy(c, j, 16);
	for (size_t i = 0, m; i < n; i += m) {          /* counters first, all encrypted in one go */
		m = n - i < sizeof ks ? n - i : sizeof ks; size_t z = (m + 15) & ~(size_t)15;
		for (size_t o = 0; o < z; o += 16) { for (int k = 15; k > 11 && !++c[k]; k--) ; memcpy(ks + o, c, 16); }
		aes_bulk(key, AES_ENC, 0, ks, z);
		for (size_t o = 0; o < m; o++) d[i + o] ^= ks[o];
	}
	if (encrypt) ghash(y, &g, d, n);
	be64(l, an * 8); be64(l + 8, n * 8); ghash(y, &g, l, 16);
	enc(w, j, tag); ark(tag, y);
}

/* ---- zlib: stored blocks out, full inflate in ---- */
static uint32_t adler(const uint8_t *p, size_t n) { uint32_t a = 1, b = 0; while (n) { size_t m = n < 5552 ? n : 5552; n -= m; while (m--) { a += *p++; b += a; } a %= 65521; b %= 65521; } return b << 16 | a; }
struct inf { const uint8_t *in; size_t n, at; uint32_t bits; int nb, err; uint8_t *out; size_t on, cap; };
static int bits(struct inf *s, int k)
{
	while (s->nb < k) { if (s->at >= s->n) { s->err = 1; return 0; } s->bits |= (uint32_t)s->in[s->at++] << s->nb; s->nb += 8; }
	int v = s->bits & ((1u << k) - 1); s->bits >>= k; s->nb -= k; return v;
}
struct huf { short cnt[16], sym[288]; };
static int build(struct huf *h, const uint8_t *len, int n)
{
	short off[16]; int left = 1;
	memset(h->cnt, 0, sizeof h->cnt);
	for (int i = 0; i < n; i++) h->cnt[len[i]]++;
	for (int i = 1; i < 16; i++) if ((left = left * 2 - h->cnt[i]) < 0) return -1;
	off[1] = 0; for (int i = 1; i < 15; i++) off[i + 1] = off[i] + h->cnt[i];
	for (int i = 0; i < n; i++) if (len[i]) h->sym[off[len[i]]++] = i;
	return 0;
}
static int sym(struct inf *s, const struct huf *h)
{
	int code = 0, first = 0, idx = 0;
	for (int l = 1; l < 16 && !s->err; l++) { code |= bits(s, 1); int c = h->cnt[l]; if (code - c < first) return h->sym[idx + code - first]; idx += c; first = (first + c) << 1; code <<= 1; }
	s->err = 1; return 256;
}
static void put(struct inf *s, uint8_t c) { if (s->on < s->cap) s->out[s->on++] = c; else s->err = 1; }
static long inflate_z(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
	static const short lb[] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258}, le[] = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0},
		db[] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577}, de[] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};
	static const uint8_t ord[] = {16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
	struct inf s = { in, n, 2, 0, 0, 0, out, 0, cap }; static struct huf L, D; uint8_t len[320]; int last;
	if (n < 6 || (in[0] & 15) != 8 || (in[0] << 8 | in[1]) % 31 || in[1] & 32) return -1;
	do {
		last = bits(&s, 1); int t = bits(&s, 2);
		if (t == 0) {
			s.bits = s.nb = 0;
			if (s.at + 4 > n) return -1;
			size_t k = in[s.at] | in[s.at + 1] << 8, c = in[s.at + 2] | in[s.at + 3] << 8; s.at += 4;
			if (k != (~c & 0xffff) || k > n - s.at || k > cap - s.on) return -1;
			memcpy(out + s.on, in + s.at, k); s.on += k; s.at += k;
			continue;
		}
		if (t == 3) return -1;
		if (t == 1) { int i = 0; for (; i < 144; i++) len[i] = 8; for (; i < 256; i++) len[i] = 9; for (; i < 280; i++) len[i] = 7; for (; i < 288; i++) len[i] = 8; build(&L, len, 288); memset(len, 5, 30); build(&D, len, 30); }
		else {
			int nl = bits(&s, 5) + 257, nd = bits(&s, 5) + 1, nc = bits(&s, 4) + 4, i = 0;
			if (nl > 286 || nd > 30) return -1;
			memset(len, 0, 19); for (int k = 0; k < nc; k++) len[ord[k]] = bits(&s, 3);
			if (build(&L, len, 19)) return -1;
			while (i < nl + nd && !s.err) {
				int c = sym(&s, &L), v = 0, k;
				if (c < 16) { len[i++] = c; continue; }
				if (c == 16) { if (!i) return -1; v = len[i - 1]; k = 3 + bits(&s, 2); } else if (c == 17) k = 3 + bits(&s, 3); else if (c == 18) k = 11 + bits(&s, 7); else return -1;
				if (i + k > nl + nd) return -1;
				while (k--) len[i++] = v;
			}
			if (s.err || !len[256] || build(&L, len, nl) || build(&D, len + nl, nd)) return -1;
		}
		for (;;) {
			int c = sym(&s, &L);
			if (s.err) return -1;
			if (c == 256) break;
			if (c < 256) { put(&s, c); continue; }
			if ((c -= 257) > 28) return -1;
			int k = lb[c] + bits(&s, le[c]), d = sym(&s, &D);
			if (s.err || d > 29) return -1;
			size_t ds = db[d] + bits(&s, de[d]);
			if (ds > s.on) return -1;
			while (k--) put(&s, s.out[s.on - ds]);
		}
	} while (!last && !s.err);
	if (s.err || s.at + 4 > n + s.nb / 8) return -1;
	s.at -= s.nb / 8; const uint8_t *a = in + s.at;
	return s.at + 4 <= n && ((uint32_t)a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3]) == adler(out, s.on) ? (long)s.on : -1;
}

/* ---- inform packet ---- */
int hex2bin(const char *h, uint8_t *b, int n)
{
	for (int i = 0; i < 2 * n; i++) {
		char c = h[i]; int v = c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1;
		if (v < 0) return -1;
		b[i / 2] = i & 1 ? b[i / 2] | v : v << 4;
	}
	return h[2 * n] ? -1 : 0;
}
static void be32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
long inform_encode(const uint8_t mac[6], const char *key, int g, const uint8_t iv[16], const char *js, size_t n, uint8_t *o, size_t cap)
{
	uint8_t k[16], *p = o + 40; size_t z = 2;
	if (hex2bin(key, k, 16) || 40 + n + n / 65535 * 5 + 64 > cap) return -1;
	p[0] = 0x78; p[1] = 1;
	for (size_t i = 0;;) { size_t m = n - i < 65535 ? n - i : 65535; p[z] = i + m == n; p[z+1] = m; p[z+2] = m >> 8; p[z+3] = ~m; p[z+4] = ~m >> 8; memcpy(p + z + 5, js + i, m); z += 5 + m; i += m; if (i == n) break; }
	be32(p + z, adler((const uint8_t *)js, n)); z += 4;
	memset(o, 0, 40); memcpy(o, "TNBU", 4); memcpy(o + 8, mac, 6); o[15] = g ? 0x0b : 0x03; memcpy(o + 16, iv, 16); o[35] = 1;
	if (g) { be32(o + 36, z + 16); gcm(k, iv, o, 40, p, z, 1, p + z); return 40 + z + 16; }
	int pad = 16 - z % 16; memset(p + z, pad, pad); z += pad; be32(o + 36, z);
	aes_bulk(k, AES_ENC | AES_CBC, iv, p, z);
	return 40 + z;
}
long inform_decode(const uint8_t *b, size_t bn, const char *key, char *out, size_t cap)
{
	uint8_t k[16], tag[16]; long r = -1;
	if (bn < 40 || memcmp(b, "TNBU", 4) || rd32(b + 32) != 1 || hex2bin(key, k, 16) || !cap) return -1;
	int fl = b[14] << 8 | b[15]; size_t n = rd32(b + 36);
	/* a reply that is not encrypted could come from anyone: refuse it */
	if (n > bn - 40 || n < 16 || !(fl & 9) || fl & 4) return -1;
	uint8_t *d = malloc(n); if (!d) return -1;
	memcpy(d, b + 40, n);
	if (fl & 8) {
		uint8_t x = 0; n -= 16; gcm(k, b + 16, b, 40, d, n, 0, tag);
		for (int i = 0; i < 16; i++) x |= tag[i] ^ d[n + i];
		if (x) goto done;
	} else {
		if (n % 16) goto done;
		aes_bulk(k, AES_CBC, b + 16, d, n);
		int pad = d[n - 1]; if (!pad || pad > 16) goto done;
		for (int i = 1; i <= pad; i++) if (d[n - i] != pad) goto done;
		n -= pad;
	}
	if (fl & 2) r = inflate_z(d, n, (uint8_t *)out, cap - 1);
	else if (n < cap) { memcpy(out, d, n); r = n; }
	if (r >= 0) out[r] = 0;
done:	free(d); return r;
}

/* ---- JSON ---- */
static const char *ws(const char *p) { while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++; return p; }
static int hex4(const char *p) { int v = 0; for (int i = 0; i < 4; i++) { char c = p[i]; int d = c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 87 : -1; if (d < 0) return -1; v = v << 4 | d; } return v; }
/* p at the opening quote; out may be NULL. Returns past the closing quote, or NULL. */
static const char *jstr(const char *p, char *out, size_t cap, long *n)
{
	size_t k = 0;
#define PUT(c) do { if (out) { if (k + 1 >= cap) return NULL; out[k] = (char)(c); } k++; } while (0)
	for (p++; *p != '"'; ) {
		if (!*p) return NULL;
		if (*p != '\\') { PUT(*p); p++; continue; }
		p++;
		if (*p == 'u') {
			long c = hex4(p + 1); if (c < 0) return NULL; p += 5;
			if (c >= 0xd800 && c < 0xdc00 && p[0] == '\\' && p[1] == 'u') { int l = hex4(p + 2); if (l >= 0xdc00 && l < 0xe000) { c = 0x10000 + ((c - 0xd800) << 10) + l - 0xdc00; p += 6; } }
			if (!c) return NULL;
			if (c < 0x80) PUT(c); else if (c < 0x800) { PUT(0xc0 | c >> 6); PUT(0x80 | (c & 63)); }
			else if (c < 0x10000) { PUT(0xe0 | c >> 12); PUT(0x80 | (c >> 6 & 63)); PUT(0x80 | (c & 63)); }
			else { PUT(0xf0 | c >> 18); PUT(0x80 | (c >> 12 & 63)); PUT(0x80 | (c >> 6 & 63)); PUT(0x80 | (c & 63)); }
			continue;
		}
		static const char f[] = "\"\\/bfnrt", t[] = "\"\\/\b\f\n\r\t"; const char *q = *p ? strchr(f, *p) : NULL;
		if (!q) return NULL;
		PUT(t[q - f]); p++;
	}
	if (out) { if (cap <= k) return NULL; out[k] = 0; }
	if (n) *n = k;
	return p + 1;
}
static const char *skip(const char *p)
{
	int depth = 0;
	do {
		p = ws(p);
		if (*p == '"') { if (!(p = jstr(p, NULL, 0, NULL))) return NULL; }
		else if (*p == '{' || *p == '[') { depth++; p++; }
		else if (*p == '}' || *p == ']') { depth--; p++; }
		else if (*p == ',' || *p == ':') { if (!depth) return p; p++; }
		else { const char *q = p; while (*p && !strchr(",:{}[]\" \t\r\n", *p)) p++; if (p == q) return NULL; }
	} while (depth > 0);
	return p;
}
int json_get(const char *p, const char *key, char *out, size_t cap)
{
	char k[64]; long n;
	if (*(p = ws(p)) != '{') return -1;
	for (p++;;) {
		p = ws(p);
		if (*p == ',') { p++; continue; }
		if (*p != '"') return -1;
		const char *q = jstr(p, k, sizeof k, &n);
		if (!q) { k[0] = 0; if (!(q = jstr(p, NULL, 0, NULL))) return -1; }
		p = ws(q); if (*p++ != ':') return -1;
		p = ws(p);
		if (!strcmp(k, key)) {
			if (*p == '"') return jstr(p, out, cap, &n) ? (int)n : -1;
			for (n = 0; p[n] && strchr("+-.0123456789eEtrufals", p[n]); n++) if ((size_t)n + 1 >= cap) return -1; else out[n] = p[n];
			out[n] = 0; return n ? (int)n : -1;
		}
		if (!(p = skip(p))) return -1;
	}
}
void sb_f(struct sb *s, const char *f, ...)
{
	va_list a; va_start(a, f);
	int n = vsnprintf(s->p + s->n, s->cap - s->n, f, a); va_end(a);
	if (n < 0 || (size_t)n >= s->cap - s->n) { s->over = 1; s->p[s->n] = 0; } else s->n += n;
}
/* length of the character at p, 0 = not proper UTF-8. Network names nearby are arbitrary bytes, and one of them must not spoil the whole report */
static int utf8(const uint8_t *p)
{
	int n = *p >= 0xc2 && *p < 0xe0 ? 2 : *p >= 0xe0 && *p < 0xf0 ? 3 : *p >= 0xf0 && *p < 0xf5 ? 4 : 0;
	for (int i = 1; i < n; i++) if ((p[i] & 0xc0) != 0x80) return 0;
	return (*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] > 0x9f) || (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] > 0x8f) ? 0 : n;
}
void sb_js(struct sb *s, const char *v)
{
	sb_f(s, "\"");
	for (; *v; v++) if (*v == '"' || *v == '\\') sb_f(s, "\\%c", *v); else if ((unsigned char)*v < 32) sb_f(s, "\\u%04x", *v); else if (!(*v & 0x80)) sb_f(s, "%c", *v);
	else { int n = utf8((const uint8_t *)v); if (n) { sb_f(s, "%.*s", n, v); v += n - 1; } else sb_f(s, "\\ufffd"); }
	sb_f(s, "\"");
}

/* ---- system_cfg ---- */
const char *cfg_get(const char *c, const char *key, char *out, size_t cap)
{
	size_t kn = strlen(key);
	for (; c && *c; c = strchr(c, '\n'), c = c ? c + 1 : NULL)
		if (!strncmp(c, key, kn) && c[kn] == '=') {
			size_t n = strcspn(c + kn + 1, "\r\n");
			if (n >= cap) return NULL;
			memcpy(out, c + kn + 1, n); out[n] = 0; return out;
		}
	return NULL;
}
static const char *g3(const char *cfg, const char *sec, int n, const char *k, char *out, size_t cap) { char key[80]; snprintf(key, sizeof key, "%s.%d.%s", sec, n, k); return cfg_get(cfg, key, out, cap); }
static int is(const char *cfg, const char *sec, int n, const char *k, const char *want) { char v[64]; return g3(cfg, sec, n, k, v, sizeof v) && !strcmp(v, want); }
/* values that mean the same as a missing line: left out, the store is small */
static int idle_line(const char *k, const char *v, int n)
{
#define V(s) (n == sizeof s - 1 && !memcmp(v, s, sizeof s - 1))
	if (!strcmp(k, "status")) return V("enabled");
	if (!strcmp(k, "usage")) return V("user");
	if (!strcmp(k, "txpower")) return !(n > 0 && *v >= '0' && *v <= '9');          /* "auto" */
	if (!strcmp(k, "pmf.mode")) return !V("2");             /* anything else is optional */
	return strcmp(k, "ssid") && strcmp(k, "wpa.psk") && strcmp(k, "id") && strcmp(k, "devname") && (V("disabled") || V("false"));
}
void cfg_filter(const char *c, struct sb *o)
{
	static const char *w[] = { "ssid", "status", "parent", "devname", "id", "hide_ssid", "l2_isolation", "dtim_period", "is_guest", "security", "mac_acl.status", "mac_acl.policy", "mac_acl.list", "schedule_enabled", "vwire", "vport", "element_adopt", "usage", 0 },
		*a[] = { "ssid", "status", "br.devname", "wpa", "wpa.psk", "wpa.key.1.mgmt", "wpa.group_rekey", "wpa3.support", "wpa3.transition", "pmf.status", "pmf.mode", "is_guest", "wpa.psk_file.status", "radius.macacl.status", 0 },
		*r[] = { "phyname", "channel", "ieee_mode", "status", "txpower_mode", "txpower", 0 },
		*usual[] = { "interval=5", "timeout=1000", "ema_samples=60", "size=56", "status=disabled", 0 };       /* pathmon */
	int listed = 0;
	for (; c && *c; c = strchr(c, '\n'), c = c ? c + 1 : NULL) {
		int n = strcspn(c, "\r\n"), e = strcspn(c, "=\r\n"), i = 0, d = 0; const char **l = 0; char k[80] = "";
		if (!strncmp(c, "wireless.", 9)) { l = w; i = 9; } else if (!strncmp(c, "aaa.", 4)) { l = a; i = 4; } else if (!strncmp(c, "radio.", 6)) { l = r; i = 6; }
		int keep = !strncmp(c, "mesh.", 5) || !strncmp(c, "radio.countrycode=", 18);
		if (!strncmp(c, "pathmon.", 8) && n < 64) { keep = 1; for (l = usual; *l; l++) if ((int)strlen(*l) == n - 8 && !memcmp(c + 8, *l, n - 8)) keep = 0; l = 0; }
		if (l && !keep) { d = strspn(c + i, "0123456789"); if (d && c[i + d] == '.' && e - i - d - 1 > 0 && e - i - d - 1 < (int)sizeof k) { snprintf(k, sizeof k, "%.*s", e - i - d - 1, c + i + d + 1); for (; *l; l++) if (!strcmp(*l, k)) keep = !idle_line(k, c + e + 1, n - e - 1); } }
		/* a list of MAC addresses: one line says that there is one, the store is small */
		if (l && !keep && i == 9 && d && !strncmp(k, "mac_acl.", 8) && e > 4 && !strncmp(c + e - 4, ".mac", 4) && n > e + 1 && atoi(c + 9) != listed) sb_f(o, "wireless.%d.mac_acl.list=1\n", listed = atoi(c + 9));
		if (keep) sb_f(o, "%.*s\n", n, c);
	}
}
static int plain(const char *s) { for (; *s; s++) if ((unsigned char)*s < 32) return 0; return 1; }
static void country(const char *cfg, char cc[3])
{
	static const char t[] = "356IN840US826GB276DE250FR036AU124CA702SG784AE380IT724ES528NL392JP554NZ752SE756CH040AT056BE616PL076BR710ZA682SA458MY360ID144LK524NP050BD";
	char v[8]; strcpy(cc, "00");
	if (cfg_get(cfg, "radio.countrycode", v, sizeof v)) for (const char *p = t; *p; p += 5) if (atoi(v) == (p[0]-'0')*100 + (p[1]-'0')*10 + p[2]-'0') { cc[0] = p[3]; cc[1] = p[4]; }
}
int hostapd_conf(const char *cfg, int na, int force, int novlan, const char *ifn, const uint8_t base[6], struct sb *o, struct radio *r)
{
	char v[128], phy[32] = "", mode[32] = "", cc[3]; int rn = 0;
	memset(r, 0, sizeof *r); r->na = na;
	for (int n = 1; n <= 4 && !rn; n++) {
		if (!g3(cfg, "radio", n, "ieee_mode", mode, sizeof mode) || strstr(mode, "6e") || !!strstr(mode, "ng") == na) continue;
		if (g3(cfg, "radio", n, "phyname", phy, sizeof phy)) rn = n;
	}
	if (!rn || is(cfg, "radio", rn, "status", "disabled")) return 0;
	r->channel = g3(cfg, "radio", rn, "channel", v, sizeof v) ? atoi(v) : 0;        /* "auto" = 0 */
	r->width = strstr(mode, "80") || strstr(mode, "160") ? 80 : strstr(mode, "40") ? 40 : 20;
	r->autoch = !r->channel;
	if (!na) { if (r->channel < 1 || r->channel > 13) r->channel = 1 + base[4] % 3 * 5; if (r->width > 40) r->width = 40; }
	else { int c = force ? force : r->channel; if (!((c >= 36 && c <= 48 && !(c & 3)) || (c >= 149 && c <= 165 && c % 4 == 1) || force)) c = 36; r->channel = c; if (c == 165) r->width = 20; }
	country(cfg, cc);
	/* with no known country only the channels allowed everywhere at low power */
	sb_f(o, "driver=nl80211\nctrl_interface=/var/run/hostapd\nlogger_syslog=-1\nlogger_syslog_level=2\nhw_mode=%c\nchannel=%d\nieee80211n=1\nwmm_enabled=1\n%s", na ? 'a' : 'g', r->channel, force ? "noscan=1\n" : "");
	if (strcmp(cc, "00")) sb_f(o, "country_code=%s\nieee80211d=1\n", cc);
	int up = na ? (r->channel < 149 ? (r->channel / 4 & 1) : (r->channel - 149) / 4 % 2 == 0) : r->channel <= 7;
	if (r->width >= 40) sb_f(o, "ht_capab=[HT40%c][SHORT-GI-20][SHORT-GI-40]\n", up ? '+' : '-'); else sb_f(o, "ht_capab=[SHORT-GI-20]\n");
	if (na) { int first = r->channel >= 149 ? 149 + (r->channel - 149) / 16 * 16 : 36 + (r->channel - 36) / 16 * 16; sb_f(o, "ieee80211ac=1\nvht_oper_chwidth=%d\n", r->width == 80); if (r->width == 80) sb_f(o, "vht_oper_centr_freq_seg0_idx=%d\n", first + 6); }
	for (int n = 1; n <= 32; n++) {
		char ssid[128], psk[128] = "", mg[32] = "", wpa[8] = "0", br[32] = "br0"; struct vap *p = &r->v[r->nvap];
		if (!is(cfg, "wireless", n, "parent", phy) || !g3(cfg, "wireless", n, "ssid", ssid, sizeof ssid) || !*ssid) continue;
		if (is(cfg, "wireless", n, "status", "disabled") || is(cfg, "aaa", n, "status", "disabled")) continue;
		if (is(cfg, "wireless", n, "vwire", "enabled") || is(cfg, "wireless", n, "vport", "enabled") || is(cfg, "wireless", n, "element_adopt", "enabled") || is(cfg, "wireless", n, "usage", "downlink")) continue;
		g3(cfg, "aaa", n, "wpa", wpa, sizeof wpa); g3(cfg, "aaa", n, "wpa.psk", psk, sizeof psk); g3(cfg, "aaa", n, "wpa.key.1.mgmt", mg, sizeof mg); g3(cfg, "aaa", n, "br.devname", br, sizeof br);
		int vlan = 0, w3 = is(cfg, "aaa", n, "wpa3.support", "enabled"), tr = is(cfg, "aaa", n, "wpa3.transition", "enabled"), open = !strcmp(wpa, "0") && !*mg && !*psk && is(cfg, "wireless", n, "security", "none"), ok;
		/* UniFi sends "enabled, deny" with no list for every network without a filter */
		int acl = is(cfg, "wireless", n, "mac_acl.status", "enabled") && (!is(cfg, "wireless", n, "mac_acl.policy", "deny") || is(cfg, "wireless", n, "mac_acl.list", "1"));
		/* anything not understood keeps the SSID off the air: never open, never on the wrong network */
		ok = strlen(ssid) <= 32 && plain(ssid) && plain(psk) && r->nvap < 4;
		ok = ok && !is(cfg, "aaa", n, "is_guest", "true") && !is(cfg, "wireless", n, "is_guest", "true") && !acl && !is(cfg, "aaa", n, "radius.macacl.status", "enabled") && !is(cfg, "aaa", n, "wpa.psk_file.status", "enabled") && !is(cfg, "wireless", n, "schedule_enabled", "enabled");
		if (strcmp(br, "br0")) { char *e; if (strncmp(br, "br0.", 4) || (vlan = strtol(br + 4, &e, 10)) < 1 || vlan > 4094 || *e) ok = 0; }
		if (!open) ok = ok && (!strcmp(wpa, "2") || !strcmp(wpa, "3")) && strlen(psk) >= 8 && strlen(psk) <= 63 && (strstr(mg, "PSK") || strstr(mg, "SAE")) && !strstr(mg, "EAP");
		if (!ok || (vlan && novlan)) {          /* the reason, for the log: no password in it */
			static const char *const no[][3] = { { "aaa", "is_guest", "true" }, { "wireless", "is_guest", "true" }, { "wireless", "mac_acl.status", "enabled" }, { "aaa", "radius.macacl.status", "enabled" }, { "aaa", "wpa.psk_file.status", "enabled" }, { "wireless", "schedule_enabled", "enabled" } };
			char *w = r->why; int room = sizeof r->why, k = 0; if (!r->skipped) for (; k < 6 && (!is(cfg, no[k][0], n, no[k][1], no[k][2]) || (k == 2 && !acl)); k++) ;
			if (!r->skipped++) { if (k < 6) snprintf(w, room, "%.32s: %s", ssid, no[k][1]); else snprintf(w, room, "%.32s: bridge %.12s, wpa %.4s, %.20s, password of %d", ssid, br, wpa, mg, (int)strlen(psk)); } continue; }           /* VLANs do not cross the mesh */
		strcpy(p->ssid, ssid); p->vlan = vlan; if (vlan) snprintf(p->br, sizeof p->br, "br0.%d", vlan); else strcpy(p->br, "br0");
		if (r->nvap) snprintf(p->ifn, sizeof p->ifn, "%.10s_%d", ifn, r->nvap); else snprintf(p->ifn, sizeof p->ifn, "%.15s", ifn);
		g3(cfg, "wireless", n, "id", p->id, sizeof p->id); g3(cfg, "wireless", n, "devname", p->dev, sizeof p->dev);
		sb_f(o, "%s=%s\nbssid=%02x:%02x:%02x:%02x:%02x:%02x\nbridge=%s\nssid2=\"%s\"\nutf8_ssid=1\nauth_algs=1\nap_max_inactivity=300\nmax_num_sta=32\n", r->nvap ? "bss" : "interface", p->ifn, base[0], base[1], base[2], base[3], base[4], base[5] + r->nvap, p->br, ssid);
		if (is(cfg, "wireless", n, "hide_ssid", "true")) sb_f(o, "ignore_broadcast_ssid=1\n");
		if (is(cfg, "wireless", n, "l2_isolation", "enabled")) sb_f(o, "ap_isolate=1\n");
		if (g3(cfg, "wireless", n, "dtim_period", v, sizeof v) && atoi(v) >= 1 && atoi(v) <= 10) sb_f(o, "dtim_period=%d\n", atoi(v));
		p->hide = is(cfg, "wireless", n, "hide_ssid", "true"); p->isolate = is(cfg, "wireless", n, "l2_isolation", "enabled"); strcpy(p->psk, open ? "" : psk);
		if (!open) {
			int sae = w3 || !strcmp(mg, "SAE"), only = sae && !tr;
			p->sae = sae + only; p->pmf = !is(cfg, "aaa", n, "pmf.status", "enabled") ? 0 : is(cfg, "aaa", n, "pmf.mode", "2") ? 2 : 1; if (p->pmf < p->sae) p->pmf = p->sae;
			p->rekey = g3(cfg, "aaa", n, "wpa.group_rekey", v, sizeof v) ? atoi(v) : 86400; if (p->rekey) p->rekey = p->rekey < 60 ? 60 : p->rekey > 604800 ? 604800 : p->rekey;
			sb_f(o, "wpa=2\nrsn_pairwise=CCMP\nwpa_passphrase=%s\nwpa_key_mgmt=%s\nieee80211w=%d\n", psk, only ? "SAE" : sae ? "WPA-PSK SAE" : "WPA-PSK", p->pmf);
			if (sae) sb_f(o, "sae_require_mfp=1\nsae_pwe=2\n");
			if (g3(cfg, "aaa", n, "wpa.group_rekey", v, sizeof v) && atoi(v) >= 0) sb_f(o, "wpa_group_rekey=%d\n", atoi(v));
		}
		r->nvap++;
	}
	return r->nvap;
}
int mesh_conf(const char *cfg, struct sb *o, struct mesh *m)
{
	char v[128], psk[128], cc[3]; memset(m, 0, sizeof *m);
	if (!cfg_get(cfg, "mesh.status", v, sizeof v) || strcmp(v, "enabled")) return 0;
	for (int n = 1; n <= 32; n++) {
		if (!is(cfg, "wireless", n, "vwire", "enabled") || !g3(cfg, "wireless", n, "ssid", m->ssid, sizeof m->ssid) || !*m->ssid || !plain(m->ssid)) continue;
		if (!g3(cfg, "aaa", n, "wpa.psk", psk, sizeof psk) || strlen(psk) < 8 || strlen(psk) > 64 || !plain(psk)) continue;
		if (!g3(cfg, "wireless", n, "devname", m->dev, sizeof m->dev)) m->dev[0] = 0;
		strcpy(m->psk, psk); m->v3 = cfg_get(cfg, "mesh.version", v, sizeof v) && !strcmp(v, "3"); country(cfg, cc);
		sb_f(o, "ctrl_interface=/var/run/wpa\n");
		if (strcmp(cc, "00")) sb_f(o, "country=%s\n", cc);
		sb_f(o, "network={\n\tssid=");
		for (const char *p = m->ssid; *p; p++) sb_f(o, "%02x", (uint8_t)*p);
		sb_f(o, strlen(psk) == 64 ? "\n\tpsk=%s\n" : "\n\tpsk=\"%s\"\n", psk);
		sb_f(o, "\tscan_ssid=1\n\tkey_mgmt=WPA-PSK\n\tproto=RSN\n\tpairwise=CCMP\n\tgroup=CCMP\n");
		int k = 0; uint8_t b[6];
		for (int i = 1; i <= 2; i++) {          /* Mesh Parent chosen in the controller */
			char key[20], h[13]; int j = 0; snprintf(key, sizeof key, "mesh.serial%d", i & 3);
			if (!cfg_get(cfg, key, v, sizeof v)) continue;
			for (const char *p = v; *p && j < 12; p++) if (*p != ':') h[j++] = *p;
			h[j] = 0;
			if (hex2bin(h, b, 6)) continue;
			memcpy(m->parent[i - 1], b, 6);
			sb_f(o, "%s00:%02x:%02x:%02x:%02x:00/00:ff:ff:ff:ff:00", k++ ? " " : "\tbssid_accept=", b[1], b[2], b[3], b[4]);
		}
		sb_f(o, "%s}\n", k ? "\n" : "");
		return 1;
	}
	return 0;
}
