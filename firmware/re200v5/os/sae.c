/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "sae.h"
#include "net.h"
#include "../agent/proto.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#ifndef SAE_RND
#define SAE_RND sae_random              /* tests put known numbers here */
#endif
static void wipe(void *p, u32 n) { memset(p, 0, n); __asm__ volatile("" : : "r"(p) : "memory"); }
int same_ct(const void *a, const void *b, u32 n) { const u8 *x = a, *y = b; u32 v = 0; while (n--) v |= *x++ ^ *y++; return (v - 1) >> 31; }

/* ---- SHA-256 (FIPS 180-4), HMAC, key derivation ---- */
static u32 ror(u32 v, int n) { return v >> n | v << (32 - n); }
static u32 be32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void block(u32 *h, const u8 *p)
{
	static const u32 K[64] = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };
	u32 w[16], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], z = h[7];
	for (int i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
	for (int i = 0; i < 64; i++) {
		if (i > 15) { u32 x = w[(i + 1) & 15], y = w[(i + 14) & 15]; w[i & 15] += (ror(x, 7) ^ ror(x, 18) ^ x >> 3) + w[(i + 9) & 15] + (ror(y, 17) ^ ror(y, 19) ^ y >> 10); }
		u32 t = z + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + (g ^ (e & (f ^ g))) + K[i] + w[i & 15], v = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) | (c & (a | b)));
		z = g; g = f; f = e; e = d + t; d = c; c = b; b = a; a = t + v;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += z;
}
void sha256_init(struct sha256 *s) { static const u32 i[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }; memcpy(s->h, i, 32); s->n = 0; }
void sha256_add(struct sha256 *s, const void *d, u32 n)
{
	const u8 *p = d;
	for (u32 k; n; p += k, n -= k) { u32 o = s->n & 63; k = 64 - o; if (k > n) k = n; memcpy(s->b + o, p, k); s->n += k; if (o + k == 64) block(s->h, s->b); }
}
void sha256_end(struct sha256 *s, u8 out[32])
{
	u32 n = s->n, o = n & 63; s->b[o++] = 0x80;
	if (o > 56) { memset(s->b + o, 0, 64 - o); block(s->h, s->b); o = 0; }
	memset(s->b + o, 0, 59 - o); s->b[59] = n >> 29; n <<= 3; for (int i = 0; i < 4; i++) s->b[60 + i] = n >> (24 - 8 * i);
	block(s->h, s->b); for (int i = 0; i < 32; i++) out[i] = s->h[i / 4] >> (24 - 8 * (i & 3));
	wipe(s, sizeof *s);
}
void hmac_sha256(const void *k, u32 kn, const struct seg *d, int count, u8 out[32])
{
	struct sha256 s; u8 b[64] = { 0 };
	if (kn > 64) { sha256_init(&s); sha256_add(&s, k, kn); sha256_end(&s, b); } else if (kn) memcpy(b, k, kn);
	for (int i = 0; i < 64; i++) b[i] ^= 0x36;
	sha256_init(&s); sha256_add(&s, b, 64); for (; count--; d++) sha256_add(&s, d->p, d->n);
	sha256_end(&s, out);
	for (int i = 0; i < 64; i++) b[i] ^= 0x36 ^ 0x5c;
	sha256_init(&s); sha256_add(&s, b, 64); sha256_add(&s, out, 32); sha256_end(&s, out); wipe(b, sizeof b);
}
void kdf_sha256(const u8 *k, u32 kn, const char *label, const void *ctx, u32 cn, u8 *out, u32 n)
{
	u8 h[32], c[2], l[2] = { n * 8, n * 8 >> 8 };
	for (u32 i = 1, m; n; i++, out += m, n -= m) {
		c[0] = i; c[1] = i >> 8; m = n < 32 ? n : 32;
		hmac_sha256(k, kn, (struct seg[]){ { c, 2 }, { label, strlen(label) }, { ctx, cn }, { l, 2 } }, 4, h); memcpy(out, h, m);
	}
	wipe(h, sizeof h);
}
void wpa3_ptk(const u8 pmk[32], const u8 aa[6], const u8 spa[6], const u8 an[32], const u8 sn[32], u8 ptk[48])
{
	int w = memcmp(aa, spa, 6) < 0, v = memcmp(an, sn, 32) < 0; u8 x[76];
	memcpy(x, w ? aa : spa, 6); memcpy(x + 6, w ? spa : aa, 6); memcpy(x + 12, v ? an : sn, 32); memcpy(x + 44, v ? sn : an, 32);
	kdf_sha256(pmk, 32, "Pairwise key expansion", x, 76, ptk, 48);
}
/* rnd32() alone would show its inner state to whoever sees enough of its numbers: here only hashes leave, and the state cannot be run backwards */
void sae_random(u8 *p, u32 n)
{
	static u8 st[32]; u32 v[8]; u8 o[32];
	while (n) {
		u32 m = n < 32 ? n : 32; for (int i = 0; i < 8; i++) v[i] = rnd32();
		hmac_sha256(st, 32, (struct seg[]){ { "o", 1 }, { v, 32 } }, 2, o); hmac_sha256(st, 32, (struct seg[]){ { "s", 1 }, { v, 32 } }, 2, st);
		memcpy(p, o, m); p += m; n -= m;
	}
	wipe(v, sizeof v); wipe(o, sizeof o);
}

/* ---- AES-128-CMAC (RFC 4493), BIP ---- */
static void dbl(u8 *b) { u8 c = b[0] >> 7; for (int i = 0; i < 15; i++) b[i] = b[i] << 1 | b[i + 1] >> 7; b[15] = b[15] << 1 ^ (0x87 & -c); }
void aes_cmac(const u8 k[16], const struct seg *d, int count, u8 mac[16])
{
	u8 w[176], x[16] = { 0 }, s[16] = { 0 }; int o = 0;
	aes_key(k, w); aes_enc(w, s, s); dbl(s);
	for (; count--; d++) for (u32 i = 0; i < d->n; i++) { if (o == 16) { aes_enc(w, x, x); o = 0; } x[o++] ^= ((const u8 *)d->p)[i]; }
	if (o < 16) { x[o] ^= 0x80; dbl(s); }
	for (int i = 0; i < 16; i++) x[i] ^= s[i];
	aes_enc(w, x, mac); wipe(w, sizeof w);
}
/* n: frame without the MIC, which counts as zero */
static void bip_mic(const u8 *k, const u8 *f, u32 n, u8 *mic)
{
	static const u8 zero[8]; u32 h = 24; u8 aad[20], m[16];
	memcpy(aad, f, 2); aad[1] &= ~0x38; memcpy(aad + 2, f + 4, 18);        /* without retry, power management, more data */
	if ((f[0] & 0xfc) == 0x80) h = 32;              /* a beacon's time stamp counts as zero, the radio fills it in */
	aes_cmac(k, (struct seg[]){ { aad, 20 }, { zero, h - 24 }, { f + h, n - h }, { zero, 8 } }, 4, m); memcpy(mic, m, 8);
}
u32 bip_add(struct bip *k, u8 *f, u32 n)
{
	u8 *e = f + n; k->ipn++; e[0] = 76; e[1] = 16; e[2] = k->id; e[3] = k->id >> 8; for (int i = 0; i < 6; i++) e[4 + i] = k->ipn >> 8 * i;
	bip_mic(k->key, f, n + 10, e + 10); return n + BIP_ROOM;
}
int bip_ok(struct bip *k, int count, const u8 *f, u32 n)
{
	u8 m[8]; u64 pn = 0; if (n < 24 + BIP_ROOM || ((f[0] & 0xfc) == 0x80 && n < 32 + BIP_ROOM)) return 0;
	const u8 *e = f + n - BIP_ROOM; if (e[0] != 76 || e[1] != 16) return 0;
	for (int i = 6; i--;) pn = pn << 8 | e[4 + i];
	for (; count--; k++) if (k->id && k->id == (e[2] | e[3] << 8)) {
		if (pn <= k->ipn) return 0;
		bip_mic(k->key, f, n - 8, m); if (!same_ct(m, e + 10, 8)) return 0;
		k->ipn = pn; return 1;
	}
	return 0;
}
void bip_kde(const struct bip *k, u8 o[BIP_KDE]) { memcpy(o, "\xdd\x1c\x00\x0f\xac", 5); o[5] = k->id < 6 ? 9 : 14; o[6] = k->id; o[7] = k->id >> 8; for (int i = 0; i < 6; i++) o[8 + i] = k->ipn >> 8 * i; memcpy(o + 14, k->key, 16); }
int bip_from_kde(struct bip *k, const u8 *p, u32 n)
{
	if (n < BIP_KDE || memcmp(p, "\xdd\x1c\x00\x0f\xac", 5) || p[7] || !(p[5] == 9 ? p[6] == 4 || p[6] == 5 : p[5] == 14 && (p[6] == 6 || p[6] == 7))) return 0;
	u64 pn = 0; for (int i = 6; i--;) pn = pn << 8 | p[8 + i];
	if (k->id == p[6] && same_ct(k->key, p + 14, 16)) { if (pn > k->ipn) k->ipn = pn; return 1; }  /* the same key again must not open the door to repeats */
	k->id = p[6]; k->ipn = pn; memcpy(k->key, p + 14, 16); return 1;
}

/* ---- numbers modulo the prime of P-256 and modulo its order. No branch and no address depends on a value ---- */
static const fe P = { 0xffffffff, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff }, N = { 0xfc632551, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff },
	N1 = { 0xfc632550, 0xf3b9cac2, 0xa7179e84, 0xbce6faad, 0xffffffff, 0xffffffff, 0, 0xffffffff },        /* N - 1 */
	INV = { 0xfffffffd, 0xffffffff, 0xffffffff, 0, 0, 0, 1, 0xffffffff },                                   /* power P - 2: inverse, 0 for 0 */
	ROOT = { 0, 0, 0x40000000, 0, 0, 0x40000000, 0xc0000000, 0x3fffffff },                                  /* power (P + 1) / 4: square root */
	ZERO, PLAIN = { 1 }, ONE = { 1, 0, 0, 0xffffffff, 0xffffffff, 0xffffffff, 0xfffffffe, 0 }, R2 = { 3, 0, 0xffffffff, 0xfffffffb, 0xfffffffe, 0xffffffff, 0xfffffffd, 4 },       /* from here on in Montgomery form */
	B = { 0x29c4bddf, 0xd89cdf62, 0x78843090, 0xacf005cd, 0xf7212ed6, 0xe5a220ab, 0x04874834, 0xdc30061d },
	C1 = { 0x6341949f, 0x9d899fcb, 0x7d816585, 0x8efaac9a, 0xa7b5ba47, 0xa1e0b58e, 0x01826d67, 0xf4100209 },        /* -b/a */
	C2 = { 0xf0535ba9, 0x5c8dc32d, 0x8c8cf08d, 0xc17f77a9, 0x43f892a0, 0x7696788e, 0x99c03e24, 0x98680033 },        /* b/(za) */
	Z = { 0xfffffff5, 0xffffffff, 0xffffffff, 10, 0, 0, 11, 0xfffffff5 };                                           /* z = -10 */
static u32 less(const u32 *a, const u32 *b) { u32 c = 0; for (int i = 0; i < 8; i++) c = ((u64)a[i] - b[i] - c) >> 63; return c; }
static u32 equal(const u32 *a, const u32 *b) { u32 v = 0; for (int i = 0; i < 8; i++) v |= a[i] ^ b[i]; return 1 ^ (v | -v) >> 31; }
static void pick(u32 *r, const u32 *a, u32 yes) { yes = -yes; for (int i = 0; i < 8; i++) r[i] ^= (r[i] ^ a[i]) & yes; }
/* r = c:t - m if that is not negative */
static void fold(u32 *r, const u32 *t, u32 c, const u32 *m)
{
	u32 u[8], b = 0; for (int i = 0; i < 8; i++) { u64 v = (u64)t[i] - m[i] - b; u[i] = v; b = v >> 63; }
	b = -(b & (c ^ 1)); for (int i = 0; i < 8; i++) r[i] = u[i] ^ ((u[i] ^ t[i]) & b);
}
static void madd(u32 *r, const u32 *a, const u32 *b, const u32 *m) { u32 t[8]; u64 c = 0; for (int i = 0; i < 8; i++) { c += (u64)a[i] + b[i]; t[i] = c; c >>= 32; } fold(r, t, c, m); }
static void add(u32 *r, const u32 *a, const u32 *b) { madd(r, a, b, P); }
static void sub(u32 *r, const u32 *a, const u32 *b)
{
	u32 c = 0, k; u64 v; for (int i = 0; i < 8; i++) { v = (u64)a[i] - b[i] - c; r[i] = v; c = v >> 63; }
	k = -c; v = 0; for (int i = 0; i < 8; i++) { v += (u64)r[i] + (P[i] & k); r[i] = v; v >>= 32; }
}
/* a * b / 2^256. The prime is -1 modulo 2^96, so the multiple of it that clears the lowest word is that word itself, and adding it takes no multiplication */
static void mul(u32 *r, const u32 *a, const u32 *b)
{
	u32 t[9] = { 0 };
	for (int i = 0; i < 8; i++) {
		u64 c = 0; u32 y = b[i], m, top;
#pragma GCC unroll 8
		for (int k = 0; k < 8; k++) { c += (u64)a[k] * y + t[k]; t[k] = c; c >>= 32; }
		c += t[8]; t[8] = c; top = c >> 32; m = t[0];
		t[0] = t[1]; t[1] = t[2]; c = (u64)t[3] + m; t[2] = c; c >>= 32; c += t[4]; t[3] = c; c >>= 32; c += t[5]; t[4] = c; c >>= 32;
		c += (u64)t[6] + m; t[5] = c; c >>= 32; c += (u64)t[7] + -m; t[6] = c; c >>= 32; c += (u64)t[8] + m - ((m | -m) >> 31); t[7] = c; t[8] = top + (c >> 32);
	}
	fold(r, t, t[8], P);
}
static void from_be(u32 *r, const u8 *p) { for (int i = 0; i < 8; i++) r[7 - i] = be32(p + 4 * i); }
static void to_be(u8 *p, const u32 *a) { for (int i = 0; i < 32; i++) p[31 - i] = a[i / 4] >> 8 * (i & 3); }
static void plain_be(u8 *p, const u32 *a) { fe t; mul(t, a, PLAIN); to_be(p, t); }
static u32 odd(const u32 *a) { fe t; mul(t, a, PLAIN); return t[0] & 1; }
static void curve(u32 *r, const u32 *x) { fe t; mul(t, x, x); sub(t, t, ONE); sub(t, t, ONE); sub(t, t, ONE); mul(t, t, x); add(r, t, B); }       /* x^3 - 3x + b */
static void sign(u32 *y, u32 want) { fe t; u32 o = odd(y); sub(t, ZERO, y); pick(y, t, o ^ want); }
/* Renes, Costello, Batina 2016, algorithm 4: right for every pair of points, also equal, opposite and infinite ones */
static void padd(struct pt *r, const struct pt *p, const struct pt *q)
{
	fe a, b, c, d, e, x, y, z;
	mul(a, p->x, q->x); mul(b, p->y, q->y); mul(c, p->z, q->z);
	add(d, p->x, p->y); add(e, q->x, q->y); mul(d, d, e); add(e, a, b); sub(d, d, e);
	add(e, p->y, p->z); add(x, q->y, q->z); mul(e, e, x); add(x, b, c); sub(e, e, x);
	add(x, p->x, p->z); add(y, q->x, q->z); mul(x, x, y); add(y, a, c); sub(y, x, y);
	mul(z, B, c); sub(x, y, z); add(z, x, x); add(x, x, z); sub(z, b, x); add(x, b, x);
	mul(y, B, y); add(b, c, c); add(c, b, c); sub(y, y, c); sub(y, y, a); add(b, y, y); add(y, b, y);
	add(b, a, a); add(a, b, a); sub(a, a, c); mul(b, e, y); mul(c, a, y);
	mul(y, x, z); add(r->y, y, c); mul(x, d, x); sub(r->x, x, b); mul(z, e, z); mul(b, d, a); add(r->z, z, b);
}

/* ---- long computations, in steps. One at a time ---- */
static struct work {
	struct sae *s; struct sae_net *n; int pc, i, bit; const u32 *e; fe a, b, k;             /* a = b^e or r = k * t[1] */
	struct pt t[16], r; fe x, y, x2, u, v; u32 found, flag, podd; u8 seed[32];
} W;
static struct sae_net *nets; struct sae saes[NSAE];
static void pow_set(const u32 *b, const u32 *e) { memcpy(W.b, b, 32); memcpy(W.a, ONE, 32); W.e = e; W.bit = 256; }
static int pow_go(void) { for (int i = 0; i < 32; i++) { W.bit--; mul(W.a, W.a, W.a); if (W.e[W.bit / 32] >> W.bit % 32 & 1) mul(W.a, W.a, W.b); } return W.bit > 0; }     /* the powers used are no secret */
static void mul_set(const u32 *k, const struct pt *p) { memcpy(W.k, k, 32); W.t[1] = *p; memset(&W.t[0], 0, sizeof W.t[0]); memcpy(W.t[0].y, ONE, 32); W.r = W.t[0]; W.bit = 0; }
static int mul_go(void)                 /* four bits of the factor, or two entries of the table */
{
	int n = W.bit++; if (n < 7) { padd(&W.t[2 * n + 2], &W.t[2 * n + 1], &W.t[1]); padd(&W.t[2 * n + 3], &W.t[2 * n + 2], &W.t[1]); return 1; }
	n = 63 - (n - 7); u32 d = W.k[n / 8] >> 4 * (n % 8) & 15, o[24] = { 0 };
	for (int i = 0; i < 4; i++) padd(&W.r, &W.r, &W.r);
	for (u32 i = 0; i < 16; i++) { u32 m = -(((i ^ d) - 1) >> 31); const u32 *q = W.t[i].x; for (int j = 0; j < 24; j++) o[j] |= q[j] & m; }      /* reads all entries: the cache must not tell which one */
	struct pt p; memcpy(&p, o, sizeof p); padd(&W.r, &W.r, &p); return n > 0;
}
/* a routine picks up behind the last STEP. No variable of its own survives one */
#define STEP(c, f) W.pc = c; return 1; case c: if (f) return 1

/* the network's password point for hash to element (802.11-2020 12.4.4.2.3) */
static int net_job(struct sae_net *n)
{
	switch (W.pc) {
	case 0: W.i = 0;
	next: {
		u8 h[64], lab[] = "SAE Hash to Element u1 P1", c = 1; lab[21] = lab[24] = '1' + W.i;
		hmac_sha256(n->ssid, strlen(n->ssid), (struct seg[]){ { n->pw, strlen(n->pw) } }, 1, W.seed);
		hmac_sha256(W.seed, 32, (struct seg[]){ { lab, 25 }, { &c, 1 } }, 2, h); c = 2;
		hmac_sha256(W.seed, 32, (struct seg[]){ { h, 32 }, { lab, 25 }, { &c, 1 } }, 3, h + 32);
		/* 48 bytes modulo P: upper 16 times 2^256 plus lower 32 */
		u8 hi[32] = { 0 }; fe t; memcpy(hi + 16, h, 16); from_be(t, hi); mul(t, t, R2); mul(t, t, R2); from_be(W.u, h + 16); mul(W.u, W.u, R2); add(W.u, W.u, t);
		wipe(h, sizeof h); wipe(hi, sizeof hi);
		mul(W.v, W.u, W.u); mul(W.v, W.v, Z); mul(t, W.v, W.v); add(t, t, W.v); W.flag = equal(t, ZERO); pow_set(t, INV); }
	STEP(1, pow_go());
		add(W.x, W.a, ONE); mul(W.x, W.x, C1); pick(W.x, C2, W.flag); mul(W.x2, W.x, W.v); curve(W.k, W.x); pow_set(W.k, ROOT);
	STEP(2, pow_go());
		{ fe t; mul(t, W.a, W.a); W.flag = equal(t, W.k); memcpy(W.y, W.a, 32); curve(t, W.x2); pow_set(t, ROOT); }
	STEP(3, pow_go());
		pick(W.x, W.x2, W.flag ^ 1); pick(W.y, W.a, W.flag ^ 1); sign(W.y, odd(W.u));
		struct pt p; memcpy(p.x, W.x, 32); memcpy(p.y, W.y, 32); memcpy(p.z, ONE, 32);
		if (!W.i++) { n->pt = p; goto next; }
		padd(&n->pt, &n->pt, &p); wipe(&p, sizeof p); n->ready = 1;
	}
	return 0;
}
static void addrs(const struct sae *s, u8 *o) { int w = memcmp(s->own, s->peer, 6) > 0; memcpy(o, w ? s->own : s->peer, 6); memcpy(o + 6, w ? s->peer : s->own, 6); }       /* the higher one first */
static void rnd_scalar(u32 *k) { u8 b[32]; do { SAE_RND(b, 32); from_be(k, b); } while (!less(k, N) || less(k, (const fe){ 2 })); wipe(b, 32); }
/* password element, our scalar and element */
static int commit_job(struct sae *s)
{
	u8 m[32];
	switch (W.pc) {
	case 0: addrs(s, W.seed);
		if (s->h2e) {
			static const u8 zero[32]; fe k; hmac_sha256(zero, 32, (struct seg[]){ { W.seed, 12 } }, 1, m); from_be(k, m); fold(k, k, 0, N1); madd(k, k, PLAIN, N); mul_set(k, &s->net->pt);
	STEP(1, mul_go());
			s->pwe = W.r; goto have;
		}
	again: {        /* hunting and pecking: always 40 rounds, whichever finds the point */
		u8 c = ++W.i, h[32]; fe t; if (c == 255) { s->why = SAE_REFUSED; s->status = 1; s->st = SAE_DEAD; return 0; }
		hmac_sha256(W.seed, 12, (struct seg[]){ { s->net->pw, strlen(s->net->pw) }, { &c, 1 } }, 2, h); W.flag = h[31] & 1;
		to_be(m, P); kdf_sha256(h, 32, "SAE Hunting and Pecking", m, 32, h, 32); from_be(t, h); W.flag |= less(t, P) << 1; wipe(h, 32);
		mul(W.x2, t, R2); curve(W.v, W.x2); pow_set(W.v, ROOT); }
	STEP(2, pow_go());
		{ fe t; mul(t, W.a, W.a); u32 use = W.flag >> 1 & equal(t, W.v) & (W.found ^ 1); pick(W.x, W.x2, use); pick(W.y, W.a, use); W.podd ^= (W.podd ^ W.flag) & -use; W.found |= use; }
		if (W.i < 40 || !W.found) goto again;
		sign(W.y, W.podd & 1); memcpy(s->pwe.x, W.x, 32); memcpy(s->pwe.y, W.y, 32); memcpy(s->pwe.z, ONE, 32);
	have: { fe k, t; do { rnd_scalar(s->rnd); rnd_scalar(k); madd(t, s->rnd, k, N); } while (less(t, (const fe){ 2 }));
		to_be(s->scalar, t); mul_set(k, &s->pwe); wipe(k, 32); }
	STEP(3, mul_go());
		wipe(W.k, 32); pow_set(W.r.z, INV);
	STEP(4, pow_go());
		{ fe t; mul(t, W.r.x, W.a); plain_be(s->elem, t); mul(t, W.r.y, W.a); sub(t, ZERO, t); plain_be(s->elem + 32, t); }
	}
	return 0;
}
/* the shared secret and the keys */
static int key_job(struct sae *s)
{
	switch (W.pc) {
	case 0: { fe k; from_be(k, s->pscalar); mul_set(k, &s->pwe); }
	STEP(1, mul_go());
		{ struct pt q; fe t; from_be(t, s->pelem); mul(q.x, t, R2); from_be(t, s->pelem + 32); mul(q.y, t, R2); memcpy(q.z, ONE, 32); padd(&q, &W.r, &q); mul_set(s->rnd, &q); wipe(&q, sizeof q); }
	STEP(2, mul_go());
		if (equal(W.r.z, ZERO)) { s->why = SAE_REFUSED; s->status = 1; s->st = SAE_DEAD; return 0; }
		pow_set(W.r.z, INV);
	STEP(3, pow_go());
		{ static const u8 zero[32]; fe t, k; u8 b[32], sum[32], o[64];
		mul(t, W.r.x, W.a); plain_be(b, t); hmac_sha256(s->nrej ? s->rej : zero, s->nrej ? s->nrej : 32, (struct seg[]){ { b, 32 } }, 1, b);
		from_be(t, s->scalar); from_be(k, s->pscalar); madd(t, t, k, N); to_be(sum, t); kdf_sha256(b, 32, "SAE KCK and PMK", sum, 32, o, 64);
		memcpy(s->kck, o, 32); memcpy(s->pmk, o + 32, 32); memcpy(s->pmkid, sum, 16); wipe(o, sizeof o); wipe(b, sizeof b); wipe(t, sizeof t); wipe(s->rnd, sizeof s->rnd); wipe(&s->pwe, sizeof s->pwe); }
	}
	return 0;
}

/* ---- frames ---- */
static u8 token[256]; static int tokn;          /* what the access point above wants repeated; there is one station side */
static u8 tkey[2][32]; static u32 tkat; static int tkset;
static u32 head(u8 *o, int tr, int status) { o[0] = 3; o[1] = 0; o[2] = tr; o[3] = 0; o[4] = status; o[5] = status >> 8; return 6; }
static void say(const u8 *own, const u8 *peer, int tr, int status) { u8 o[8]; u32 n = head(o, tr, status); if (status == 77) { o[n++] = 19; o[n++] = 0; } sae_tx(own, peer, o, n); }       /* 77 names the group it is about */
static void send_commit(struct sae *s)
{
	static u8 o[6 + 2 + 96 + 3 + 255]; u32 n = head(o, 1, s->h2e ? 126 : 0); int t = s->client ? tokn : 0; o[n++] = 19; o[n++] = 0;
	if (!s->h2e) { memcpy(o + n, token, t); n += t; }
	memcpy(o + n, s->scalar, 32); memcpy(o + n + 32, s->elem, 64); n += 96;
	if (s->h2e && t) { o[n++] = 255; o[n++] = 1 + t; o[n++] = 93; memcpy(o + n, token, t); n += t; }
	s->at = now_ms(); sae_tx(s->own, s->peer, o, n);
}
static void confirm(const struct sae *s, const u8 *sc, int ours, u8 *o)
{
	const u8 *a = ours ? s->scalar : s->pscalar, *b = ours ? s->elem : s->pelem, *c = ours ? s->pscalar : s->scalar, *d = ours ? s->pelem : s->elem;
	hmac_sha256(s->kck, 32, (struct seg[]){ { sc, 2 }, { a, 32 }, { b, 64 }, { c, 32 }, { d, 64 } }, 5, o);
}
static void send_confirm(struct sae *s)
{
	u8 o[40]; u32 n = head(o, 2, 0); if (s->sc < 65535) s->sc++;
	o[n] = s->sc; o[n + 1] = s->sc >> 8; confirm(s, o + n, 1, o + n + 2); s->at = now_ms(); sae_tx(s->own, s->peer, o, n + 34);
}
static void die(struct sae *s, int why) { s->why = why; s->st = SAE_DEAD; }     /* sae_work reports it */
static void check_confirm(struct sae *s)        /* the peer's, kept in conf */
{
	u8 v[32]; s->have = 0; confirm(s, s->conf, 0, v);
	if (!same_ct(v, s->conf + 2, 32)) {
		if (s->client) { die(s, SAE_WRONG); return; }
		say(s->own, s->peer, 2, 15);    /* the exchange stays: a forged confirm must not end a good one */
		if (++s->sync > SAE_SYNC) { sae_end(s); return; }
		if (!s->told) { s->told = 1; sae_result(s, SAE_WRONG); }
		return;
	}
	if (!s->client) send_confirm(s);
	s->st = SAE_ACCEPTED; s->sync = 0; s->at = now_ms(); sae_result(s, SAE_OK);
}
void sae_end(struct sae *s) { if (W.s == s) wipe(&W, sizeof W); wipe(s, sizeof *s); }
static struct sae *find(const u8 *own, const u8 *peer) { for (int i = 0; i < NSAE; i++) if (saes[i].st && !memcmp(saes[i].peer, peer, 6) && !memcmp(saes[i].own, own, 6)) return &saes[i]; return 0; }
static struct sae *room(struct sae_net *n, const u8 *own, const u8 *peer)
{
	struct sae *b = 0; u32 now = now_ms(); int best = 0;
	for (int i = 0; i < NSAE; i++) {        /* free, else finished, else a client that has been silent for a second */
		struct sae *s = &saes[i]; int v = !s->st ? 4 : s->st == SAE_ACCEPTED ? 3 : !s->client && (s->st == SAE_COMMITTED || s->st == SAE_KEYED) && now - s->at > 1000 ? 2 : 0;
		if (v > best || (v && v == best && now - s->at > now - b->at)) { b = s; best = v; }
	}
	if (!b) return 0;
	sae_end(b); b->net = n; memcpy(b->own, own, 6); memcpy(b->peer, peer, 6); b->st = SAE_COMMIT; b->at = now; return b;
}
void sae_net_set(struct sae_net *n, const char *ssid, const char *pw, int modes)
{
	for (int i = 0; i < NSAE; i++) if (saes[i].st && saes[i].net == n) sae_end(&saes[i]);
	if (W.n == n) wipe(&W, sizeof W);
	if (!n->listed) { n->listed = 1; n->next = nets; nets = n; }
	n->ssid = ssid; n->pw = pw; n->modes = pw && *pw ? modes : 0; n->ready = 0; wipe(&n->pt, sizeof n->pt);
}
int sae_start(struct sae_net *n, const u8 own[6], const u8 peer[6], int h2e)
{
	if (!(n->modes & (h2e ? SAE_H2E : SAE_HNP))) return -1;
	struct sae *s = find(own, peer); if (s) sae_end(s);
	for (int i = 0; i < NSAE; i++) if (saes[i].st && saes[i].client) sae_end(&saes[i]);
	tokn = 0; if (!(s = room(n, own, peer))) return -1;
	s->client = 1; s->h2e = !!h2e; return 0;
}
static void make_token(int k, const u8 *own, const u8 *peer, u8 *o) { hmac_sha256(tkey[k], 32, (struct seg[]){ { own, 6 }, { peer, 6 } }, 2, o); }
static int token_ok(const u8 *own, const u8 *peer, const u8 *t, u32 n) { u8 m[32]; for (int k = 0; k < 2; k++) { make_token(k, own, peer, m); if (tkset > k && n == 32 && same_ct(m, t, 32)) return 1; } return 0; }
static void ask_token(const u8 *own, const u8 *peer, int h2e)
{
	u8 o[48]; u32 n = head(o, 1, 76); o[n++] = 19; o[n++] = 0;
	if (!tkset) { SAE_RND(tkey[0], 32); tkset = 1; tkat = now_ms(); }
	if (h2e) { o[n++] = 255; o[n++] = 33; o[n++] = 93; }
	make_token(0, own, peer, o + n); sae_tx(own, peer, o, n + 32);
}
/* scalar and element as they must be: 1 < scalar < order, coordinates below the prime, on the curve */
static int commit_good(const u8 *p)
{
	fe s, x, y, t; from_be(s, p); from_be(x, p + 32); from_be(y, p + 64);
	if (!less(s, N) || less(s, (const fe){ 2 }) || !less(x, P) || !less(y, P)) return 0;
	mul(x, x, R2); mul(y, y, R2); mul(y, y, y); curve(t, x); return equal(t, y);
}
/* for ssh.c: borrows the workspace, a WPA3 computation under way goes on afterwards */
int p256_dh(const u8 peer[64], u8 pub[64], u8 secret[32])
{
	static const u8 gx[64] = { 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
		0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5 };
	static struct work keep; fe k, x, y, t; from_be(x, peer); from_be(y, peer + 32); if (!less(x, P) || !less(y, P)) return -1;
	mul(x, x, R2); mul(y, y, R2); mul(t, y, y); { fe c; curve(c, x); if (!equal(t, c)) return -1; }
	keep = W; rnd_scalar(k);
	for (int i = 0; i < 2; i++) {
		struct pt p; if (i) { memcpy(p.x, x, 32); memcpy(p.y, y, 32); } else { from_be(t, gx); mul(p.x, t, R2); from_be(t, gx + 32); mul(p.y, t, R2); } memcpy(p.z, ONE, 32);
		mul_set(k, &p); while (mul_go()) ; pow_set(W.r.z, INV); while (pow_go()) ;
		mul(t, W.r.x, W.a); plain_be(i ? secret : pub, t); if (!i) { mul(t, W.r.y, W.a); plain_be(pub + 32, t); }
	}
	wipe(k, sizeof k); W = keep; wipe(&keep, sizeof keep); return 0;
}
static void commit_in(struct sae_net *n, struct sae *s, const u8 *own, const u8 *peer, const u8 *b, u32 len)
{
	int st = b[4] | b[5] << 8, h2e = st == 126, res = 0, open = 0; const u8 *p = b + 6, *e = b + len, *tok = 0, *rej = 0; u32 tn = 0, rn = 0;
	if (s && s->client) {
		if (s->st != SAE_COMMITTED) return;
		if (st == 76) {         /* token wanted: same commit again, with it */
			if (len < 8 || p[0] != 19 || p[1]) return;
			p += 2; if (s->h2e) { if (e - p < 3 || p[0] != 255 || p[1] < 2 || p[2] != 93 || p[1] > e - p - 2) return; e = p + 2 + p[1]; p += 3; }
			if (e - p < 1 || e - p > 254) return;
			if (++s->sync > SAE_SYNC) { die(s, SAE_REFUSED); s->status = 76; return; }
			tokn = e - p; memcpy(token, p, tokn); send_commit(s); return;
		}
		if (st && st != 126) { die(s, SAE_REFUSED); s->status = st; return; }
		if (h2e != s->h2e) return;
	} else if (st && st != 126) return;
	if (e - p < 2) return;
	if (p[0] != 19 || p[1]) { if (!s || !s->client) { u8 o[8]; head(o, 1, 77); o[6] = p[0]; o[7] = p[1]; sae_tx(own, peer, o, 8); } return; }
	p += 2; if (!(n->modes & (h2e ? SAE_H2E : SAE_HNP)) || e - p < 96) res = 1;
	if (!res && !h2e && e - p >= 128 && !(s && s->client)) { tok = p; tn = e - p - 96; p += tn; }        /* before the scalar there; its length only follows from the frame's */
	if (!res && h2e) for (const u8 *q = p + 96; e - q >= 2; q += 2 + q[1]) {
		if (q[1] > e - q - 2) { res = 1; break; }
		if (q[0] != 255 || q[1] < 1) continue;
		if (q[2] == 33) { res = 123; break; }           /* names a password; there is only one */
		if (q[2] == 92) { rej = q + 3; rn = q[1] - 1; if (rn & 1 || rn > sizeof s->rej) { res = 1; break; } for (u32 i = 0; i < rn; i += 2) if (rej[i] == 19 && !rej[i + 1]) res = 1; }    /* says we refused what we offer: somebody in between */
		if (q[2] == 93) { tok = q + 3; tn = q[1] - 1; }
	}
	if (s && !res) {
		if (s->st > SAE_COMMIT && !memcmp(p, s->scalar, 32) && !memcmp(p + 32, s->elem, 64)) return;    /* our own, thrown back */
		if (!s->client && s->st == SAE_ACCEPTED && !memcmp(p, s->pscalar, 32)) return;
		if (!s->client && h2e == s->h2e && !memcmp(p, s->pscalar, 32) && !memcmp(p + 32, s->pelem, 64)) {       /* the same again: our answer was lost, or is not ready */
			if (s->st == SAE_COMMITTED) { if (++s->sync > SAE_SYNC) sae_end(s); else send_commit(s); }
			return;
		}
	}
	if (!res && !(s && s->client)) {
		for (int i = 0; i < NSAE; i++) open += saes[i].st && saes[i].st != SAE_ACCEPTED && !saes[i].client;
		if (open >= SAE_CLOG && !token_ok(own, peer, tok, tn)) { ask_token(own, peer, h2e); return; }
	}
	if (!res && !commit_good(p)) res = 1;
	if (res) { if (!s || !s->client) say(own, peer, 1, res); return; }
	if (!s || !s->client) { if (s) sae_end(s); if (!(s = room(n, own, peer))) return; s->h2e = h2e; }
	else { s->st = SAE_KEY; s->sync = 0; }
	memcpy(s->pscalar, p, 32); memcpy(s->pelem, p + 32, 64); s->nrej = rn; if (rn) memcpy(s->rej, rej, rn);
}
void sae_in(struct sae_net *n, const u8 own[6], const u8 peer[6], const u8 *b, u32 len)
{
	if (len < 6 || b[0] != 3 || b[1] || b[3] || !memcmp(own, peer, 6) || !n->modes) return;
	struct sae *s = find(own, peer); int st = b[4] | b[5] << 8; if (s ? s->st == SAE_DEAD : peer[0] & 1) return;
	if (b[2] == 1) { commit_in(n, s, own, peer, b, len); return; }
	if (b[2] != 2 || !s) return;
	if (st) { if (s->client && (s->st == SAE_KEY || s->st == SAE_KEYED)) { die(s, st == 15 ? SAE_WRONG : SAE_REFUSED); s->status = st; } return; }
	if (len < 40) return;
	if (s->st == SAE_ACCEPTED) {            /* our confirm was lost: again, not forever */
		u8 v[32]; if (s->client || s->sync >= SAE_SYNC) return;
		s->sync++; confirm(s, b + 6, 0, v); if (same_ct(v, b + 8, 32)) send_confirm(s);
		return;
	}
	if (s->st != SAE_KEY && s->st != SAE_KEYED && (s->client || s->st != SAE_COMMITTED)) return;
	if (s->have) return;
	memcpy(s->conf, b + 6, 34); s->have = 1;
	if (s->st == SAE_COMMITTED) s->st = SAE_KEY;    /* only now worth computing: whoever sends commits from invented addresses gets half the work out of us */
}
int sae_work(void)
{
	if (!W.s && !W.n) {
		struct sae *s = 0; struct sae_net *n = nets; u32 now = now_ms();
		for (int i = 0; i < NSAE; i++) {
			struct sae *x = &saes[i];
			if (x->st == SAE_DEAD) { if (!x->told) { x->told = 1; sae_result(x, x->why); } if (x->st == SAE_DEAD) sae_end(x); return 1; }
			if (x->st == SAE_KEYED && x->have) { check_confirm(x); return 1; }
			if ((x->st == SAE_COMMIT || x->st == SAE_KEY) && (!s || now - x->at > now - s->at)) s = x;
		}
		if (s && !(s->st == SAE_COMMIT && s->h2e && !s->net->ready)) W.s = s;
		else { if (s) n = s->net; else while (n && (n->ready || !(n->modes & SAE_H2E))) n = n->next; if (!n) return 0; W.n = n; }
	}
	if (W.n) { if (!net_job(W.n)) wipe(&W, sizeof W); return 1; }
	struct sae *s = W.s; int key = s->st == SAE_KEY;
	if (s->st == SAE_DEAD) { wipe(&W, sizeof W); return 1; }        /* refused by the peer meanwhile */
	if (key ? key_job(s) : commit_job(s)) return 1;
	wipe(&W, sizeof W); if (s->st == SAE_DEAD) return 1;
	s->sync = 0; s->at = now_ms();
	if (!key) { s->st = SAE_COMMITTED; send_commit(s); } else { s->st = SAE_KEYED; if (s->client) send_confirm(s); }
	return 1;
}
void sae_tick(void)
{
	u32 now = now_ms();
	if (tkset && now - tkat > 60000) { memcpy(tkey[1], tkey[0], 32); SAE_RND(tkey[0], 32); tkset = 2; tkat = now; }        /* the one before stays good for a minute */
	for (int i = 0; i < NSAE; i++) {
		struct sae *s = &saes[i]; u32 d = now - s->at;
		if (s->st == SAE_ACCEPTED) { if (d > SAE_KEEP) sae_end(s); continue; }
		if (s->st != SAE_COMMITTED && s->st != SAE_KEYED) continue;
		if (!s->client) { if (d > SAE_WAIT) sae_end(s); continue; }
		if (d < SAE_RETRY) continue;
		if (++s->sync > SAE_SYNC) { die(s, SAE_TIMEOUT); continue; }
		if (s->st == SAE_COMMITTED) send_commit(s); else send_confirm(s);
	}
}
