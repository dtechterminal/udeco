/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Work the MT7628 does faster than byte by byte: cached packet buffers, word copies, the AES engine. Each can be switched off. */
#pragma once
#include <stdint.h>
enum { AC_COPY = 1,     /* memcpy and memset in words, with prefetch */
	AC_RX = 2,      /* received packets are read through the cache */
	AC_TX = 4,      /* packets to send are written through the cache */
	AC_ROOM = 8,    /* frames for the air are built where the radio fetches them (needs AC_TX) */
	AC_DECAP = 16,  /* a frame from the air becomes an Ethernet frame in place */
	AC_AES = 32 };  /* AES engine for long pieces, after comparing it with the software at every start */
#ifndef ACCEL
#define ACCEL (AC_COPY | AC_RX | AC_TX | AC_ROOM | AC_DECAP | AC_AES)
#endif
#ifdef BENCH
extern uint32_t accel;                  /* digits on the serial line switch it while running */
#else
#define accel ((uint32_t)ACCEL)
#endif
void *copy_bytes(void *d, const void *s, uint32_t n);
void *copy_words(void *d, const void *s, uint32_t n);
void *fill_words(void *d, int c, uint32_t n);
uint32_t csum_words(const uint8_t *p, uint32_t n);      /* one's complement sum, folded to 16 bits, network byte order */
/* AES-128 engine; n: whole blocks. 0 = done, else nothing has been changed and software has to do it */
int aes_hw(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n);
int aes_hw_start(void);                 /* compares it with the software; 0 = in use */
void bench(void);
#ifdef __mips__
/* A line in the cache hides what a DMA engine has written, and a changed line can overwrite it later. So: throw lines out before reading
 * a received packet and before giving the buffer back; write lines out before sending. Only for buffers that share no line with others. */
#define CACHE_LINES(op, p, n) do { uint32_t a_ = (uint32_t)(p) & ~31u, e_ = (uint32_t)(p) + (n); for (; a_ < e_; a_ += 32) __asm__ volatile("cache %0, 0(%1)" : : "i"(op), "r"(a_)); } while (0)
static inline void dc_drop(void *p, uint32_t n) { __asm__ volatile("" : : : "memory"); CACHE_LINES(0x11, p, n); __asm__ volatile("sync" : : : "memory"); }
static inline void dc_out(void *p, uint32_t n) { __asm__ volatile("" : : : "memory"); CACHE_LINES(0x15, p, n); __asm__ volatile("sync" : : : "memory"); }
#endif
