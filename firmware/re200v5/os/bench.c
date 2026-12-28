/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Letter B three times on the serial line (BENCH build): what memory, packets and encryption cost on this very chip, in processor cycles.
 * Nothing is sent and no ring is touched; takes about 0.1 s. */
#if defined BENCH && defined __mips__
#include "accel.h"
#include "ap.h"
#include "app.h"
#include "../agent/proto.h"
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint32_t u32;
#define NB 1536
static u8 ba[NB] __attribute__((aligned(32))), bb[NB] __attribute__((aligned(32))), bc[NB] __attribute__((aligned(32)));
#define RAW(p) ((void *)(((u32)(p) & 0x1fffffff) | 0xa0000000u))
#define CP0(r, s) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #s : "=r"(v_)); v_; })
#define BEST(x) ({ u32 best_ = ~0u; for (int i_ = 0; i_ < 4; i_++) { u32 t_ = CP0(9, 0); x; t_ = (CP0(9, 0) - t_) * 2; if (t_ < best_) best_ = t_; } best_; })     /* the counter runs at half the clock */
static void out(const char *what, u32 cycles, u32 per, const char *unit)
{
	char l[140]; u32 t = per ? cycles * 10 / per : 0; if (per) snprintf(l, sizeof l, "bench: %-46s %8lu cycles, %lu.%lu per %s\n", what, (unsigned long)cycles, (unsigned long)(t / 10), (unsigned long)(t % 10), unit); else snprintf(l, sizeof l, "bench: %-46s %8lu cycles\n", what, (unsigned long)cycles);
	console(l);
}
static void rd8(const volatile u8 *p) { for (u32 i = 0; i < NB; i++) (void)p[i]; }
static void rd32(const volatile u32 *p) { for (u32 i = 0; i < NB / 4; i++) (void)p[i]; }
static void wr8(volatile u8 *p) { for (u32 i = 0; i < NB; i++) p[i] = i; }
static void wr32(volatile u32 *p) { for (u32 i = 0; i < NB / 4; i++) p[i] = i; }
static void cold(void) { dc_out(ba, NB); dc_out(bb, NB); dc_out(bc, NB); }
void bench(void)
{
	char l[320]; u32 c1 = CP0(16, 1), was = accel; u8 w[176], key[16], x[20];
	/* K0 3 = write-back cache; ISP/DSP = scratch RAM on the chip; DSP ASE = config 3 bit 10 */
	snprintf(l, sizeof l, "bench: processor %08lx config %08lx %08lx %08lx %08lx config7 %08lx status %08lx: cached memory mode %lu, instruction cache %lu KB, data cache %lu KB, scratch RAM %s/%s, accelerations %lu\n", (unsigned long)CP0(15, 0), (unsigned long)CP0(16, 0), (unsigned long)c1, (unsigned long)CP0(16, 2), (unsigned long)CP0(16, 3), (unsigned long)CP0(16, 7), (unsigned long)CP0(12, 0),
		(unsigned long)(CP0(16, 0) & 7), (unsigned long)((64u << (c1 >> 22 & 7)) * (1 + (c1 >> 16 & 7)) * 32 / 1024), (unsigned long)((64u << (c1 >> 13 & 7)) * (1 + (c1 >> 7 & 7)) * 32 / 1024), CP0(16, 0) >> 24 & 1 ? "yes" : "no", CP0(16, 0) >> 23 & 1 ? "yes" : "no", (unsigned long)was);
	console(l);
	cold();
	out("uncached read, bytes", BEST(rd8(RAW(ba))), NB, "access"); out("uncached read, words", BEST(rd32(RAW(ba))), NB / 4, "access");
	out("uncached write, bytes", BEST(wr8(RAW(ba))), NB, "access"); out("uncached write, words", BEST(wr32(RAW(ba))), NB / 4, "access");
	out("read through the cache, not in it yet", BEST(dc_drop(ba, NB); rd32((u32 *)ba)), NB / 32, "line"); out("the same again, in the cache", BEST(rd32((u32 *)ba)), NB / 4, "access");
	out("throwing out lines", BEST(dc_drop(ba, NB)), NB / 32, "line"); out("write a packet and push it out", BEST(wr32((u32 *)ba); dc_out(ba, NB)), NB / 32, "line");
	out("register read (switch)", BEST((void)*(volatile u32 *)0xb0110080), 0, 0);
	/* the memory work of one packet of 1514 bytes */
	out("packet, as before: two copies, bytes, uncached", BEST(copy_bytes(bb, RAW(ba), 1514); copy_bytes(RAW(bc), bb, 1514)), 1514, "byte"); cold();
	out("packet, two copies, words, uncached", BEST(copy_words(bb, RAW(ba), 1514); copy_words(RAW(bc), bb, 1514)), 1514, "byte"); cold();
	out("packet, now: one copy, words, cached", BEST(dc_drop(ba, 1514); copy_words(bc, ba, 1514); dc_out(bc, 1514); dc_drop(ba, 1514)), 1514, "byte");
	out("checksum, 1460 bytes", BEST(csum_words(ba + 54, 1460)), 1460, "byte");
	for (int i = 0; i < 16; i++) key[i] = i;
	out("AES: preparing a key", BEST(aes_key(key, w)), 0, 0); out("AES: one block out", BEST(aes_enc(w, key, x)), 0, 0); out("AES: one block back", BEST(aes_dec(w, key, x)), 0, 0);
	out("AES: 1536 bytes, software", BEST(aes_soft(key, AES_ENC, 0, ba, NB)), NB, "byte");
	int (*e)(const u8 *, int, const u8 *, u8 *, u32) = aes_engine, ok = 1; if (!e) ok = !aes_hw_start();
	if (ok) { out("AES: 1536 bytes, engine", BEST(aes_hw(key, AES_ENC, 0, ba, NB)), NB, "byte"); out("AES: 16 bytes, engine", BEST(aes_hw(key, AES_ENC, 0, ba, 16)), 0, 0); }
	aes_engine = e;
	long n = 0; out("UniFi packet, 1400 bytes, GCM", BEST(n = inform_encode(key, DEFAULT_KEY, 1, key, (char *)ba, 1400, bb, NB)), 1400, "byte"); (void)n;
	out("SHA-1 with key, 100 bytes", BEST(hmac_sha1(key, 16, ba, 100, x)), 0, 0);
	console("bench: done\n");
}
#endif
