/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copies and sums in words, and the MT7628's AES engine.
 * Engine registers: MT7628 datasheet 4.16. Descriptor layout: as used by the Linux drivers of Qwert (Padavan, GPL) and R. van Schagen (mt7628-aes, GPL). */
#include "accel.h"
#include "../agent/proto.h"
#include <string.h>
typedef uint8_t u8; typedef uint32_t u32;
#ifdef BENCH
u32 accel = ACCEL;
#endif
typedef u32 __attribute__((may_alias)) wd; typedef struct { u32 v; } __attribute__((packed, may_alias)) un;       /* un: at any address (lwl, lwr) */
#define PLAIN __attribute__((optimize("no-tree-loop-distribute-patterns")))    /* or the compiler turns these loops into calls of themselves */
#ifdef __mips__
/* line about to be written as a whole: no need to read it first */
#define MAKE_LINE(p) __asm__ volatile("pref 30, 0(%0)" : : "r"(p) : "memory")
#else
#define MAKE_LINE(p) ((void)(p))
#endif

PLAIN void *copy_bytes(void *d, const void *s, u32 n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
#define LOOP(T) \
	for (; ((uintptr_t)d & 31) && n >= 4; n -= 4, d += 4, s += 4) *(wd *)d = ((const T *)s)->v; \
	for (; n >= 32; n -= 32, d += 32, s += 32) { \
		if (n >= 96) __builtin_prefetch(s + 64);        /* never past the end: what lies there may belong to a DMA engine */ \
		MAKE_LINE(d); const T *f = (const T *)s; wd *t = (wd *)d; \
		u32 a = f[0].v, b = f[1].v, c = f[2].v, e = f[3].v; t[0] = a; t[1] = b; t[2] = c; t[3] = e; \
		a = f[4].v; b = f[5].v; c = f[6].v; e = f[7].v; t[4] = a; t[5] = b; t[6] = c; t[7] = e; \
	} \
	for (; n >= 4; n -= 4, d += 4, s += 4) *(wd *)d = ((const T *)s)->v
typedef struct { u32 v; } __attribute__((may_alias)) al;
PLAIN void *copy_words(void *d0, const void *s0, u32 n)
{
	u8 *d = d0; const u8 *s = s0;
	if (n >= 16) {
		for (; (uintptr_t)d & 3; n--) *d++ = *s++;
		if ((uintptr_t)s & 3) { LOOP(un); } else { LOOP(al); }
	}
	while (n--) *d++ = *s++;
	return d0;
}
PLAIN void *fill_words(void *d0, int c, u32 n)
{
	u8 *d = d0; u32 v = (c & 255) * 0x01010101u;
	if (n >= 16) {
		for (; (uintptr_t)d & 3; n--) *d++ = c;
		for (; n >= 16; n -= 16, d += 16) { wd *t = (wd *)d; t[0] = v; t[1] = v; t[2] = v; t[3] = v; }
	}
	while (n--) *d++ = c;
	return d0;
}
u32 csum_words(const u8 *p, u32 n)
{
	u32 s = 0, odd = (uintptr_t)p & 1, w; if (!n) return 0;
	if (odd) { s = (u32)*p++ << 8; n--; }   /* little endian from here; an odd start swaps the halves, undone below */
	if ((uintptr_t)p & 2 && n >= 2) { s += p[0] | p[1] << 8; p += 2; n -= 2; }
	for (; n >= 16; n -= 16, p += 16) for (int i = 0; i < 4; i++) { w = ((const wd *)p)[i]; s += w; s += s < w; }
	for (; n >= 4; n -= 4, p += 4) { w = *(const wd *)p; s += w; s += s < w; }
	w = 0; if (n & 2) { w = p[0] | p[1] << 8; p += 2; }
	if (n & 1) w += (u32)*p << (n & 2 ? 16 : 0);
	s += w; s += s < w; s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16);
	return odd ? s : (s >> 8 | s << 8) & 0xffff;
}

#ifdef __mips__
#include "net.h"
#include "wifi2.h"
/* ---- AES engine: ECB and CBC only. One request at a time, one buffer of its own, so nobody else's cache lines are touched. ---- */
#define SYS(a) (*(volatile u32 *)(0xb0000000u + (a)))
#define E(a) SYS(0x4000 + (a))
#define NOCACHE(p) ((void *)(((u32)(p) & 0x1fffffff) | 0xa0000000u))
#define BUS(p) ((u32)(p) & 0x1fffffff)
struct ed { volatile u32 p0, len, p1, mode, iv[4]; };
#define NE 4
#define PIECE 2048u
static struct { struct ed t[NE], r[NE]; u8 key[32]; } eng __attribute__((aligned(32)));
static u8 ebuf[PIECE] __attribute__((aligned(32))); static u32 ei; static int dead;
static int eng_up(void)
{
	struct ed *t = NOCACHE(eng.t), *r = NOCACHE(eng.r);
	SYS(0x30) |= 1u << 29; board_udelay(10); SYS(0x34) |= 1u << 29; board_udelay(10); SYS(0x34) &= ~(1u << 29); board_udelay(100);
	E(0x204) &= 0xff0; dc_out(&eng, sizeof eng); dc_out(ebuf, sizeof ebuf); ei = 0;
	for (int i = 0; i < NE; i++) { t[i].p0 = t[i].p1 = t[i].mode = 0; t[i].len = 1u << 31; r[i].p0 = BUS(ebuf); r[i].len = 0; r[i].mode = 0; }
	E(0) = BUS(eng.t); E(4) = NE; E(8) = 0; E(0x208) = 1; E(0x100) = BUS(eng.r); E(0x104) = NE; E(0x108) = NE - 1; E(0x208) = 1 << 16;
	E(0x228) = 0; E(0x20c) = 0; E(0x220) = ~0u;
	E(0x204) = 1 << 12 | 1 << 11 | 1 << 6 | 2 << 4 | 1 << 2 | 1;            /* any alignment, long descriptors, write back, bursts of 64 bytes, on */
	return (E(0x204) & 5) == 5 ? 0 : -1;
}
static int piece(const u8 *k, int mode, const u8 *iv, u32 n)            /* ebuf in place */
{
	struct ed *t = (struct ed *)NOCACHE(eng.t) + ei, *r = (struct ed *)NOCACHE(eng.r) + ei; u32 m = mode & AES_ENC ? 4 : 0, w[4], t0 = now_ms(), was = ei;
	copy_words(NOCACHE(eng.key), k, 16); if (mode & AES_CBC) { m |= 0x70; memcpy(w, iv, 16); for (int i = 0; i < 4; i++) t->iv[i] = w[i]; }
	dc_out(ebuf, n);
	r->p0 = BUS(ebuf); r->len = n << 16 | 1u << 30; t->p0 = BUS(eng.key); t->p1 = BUS(ebuf); t->mode = m; t->len = 16 << 16 | n | 1 << 14;
	__asm__ volatile("sync"); ei = (ei + 1) % NE; E(8) = ei;
	while (!(r->len >> 31)) if (now_ms() - t0 > 20) return -1;
	E(0x108) = was; dc_drop(ebuf, n); return 0;
}
int aes_hw(const u8 *k, int mode, const u8 *iv, u8 *d, u32 n)
{
	u8 v[16], nx[16]; if (dead || n & 15) return -1;
	if (!(SYS(0x30) >> 29 & 1) && eng_up()) goto broken;
	if (iv) memcpy(v, iv, 16);
	for (u32 o = 0, m; o < n; o += m) {
		m = n - o < PIECE ? n - o : PIECE; memcpy(ebuf, d + o, m); if (!(mode & AES_ENC)) memcpy(nx, ebuf + m - 16, 16);
		if (piece(k, mode, v, m)) {
			dead = 1; E(0x204) &= ~5u; logf_("AES engine does not answer: software from here on");
			if (!o) return -1;
			aes_soft(k, mode, v, d + o, n - o); return 0;           /* the first pieces are done already */
		}
		memcpy(d + o, ebuf, m); memcpy(v, mode & AES_ENC ? d + o + m - 16 : nx, 16);
	}
	return 0;
broken:	dead = 1; logf_("AES engine does not start: software only"); return -1;
}
int aes_hw_start(void)
{
	static u8 a[PIECE + 48], b[PIECE + 48]; u8 k[16], iv[16]; aes_engine = 0; dead = 0; SYS(0x30) &= ~(1u << 29);      /* clock off: the first use sets it up */
	for (int i = 0; i < 16; i++) { k[i] = i * 17 + 1; iv[i] = 200 - i * 9; }
	static const uint16_t len[] = { 16, 64, PIECE + 32 };
	for (int mode = 0; mode < 4; mode++) for (u32 l = 0; l < 3; l++) {
		u32 n = len[l];
		for (u32 i = 0; i < n; i++) a[i] = b[i] = i * 7 + mode + (i >> 8);
		aes_soft(k, mode, iv, a, n);
		if (aes_hw(k, mode, iv, b, n)) return -1;
		if (memcmp(a, b, n)) { dead = 1; logf_("AES engine: wrong result (mode %d, %lu bytes): software only", mode, (unsigned long)n); return -1; }
	}
	aes_engine = aes_hw; logf_("AES engine: agrees with the software, in use"); return 0;
}
#endif
