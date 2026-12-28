/* SPDX-License-Identifier: GPL-2.0-or-later */
/* RE200 v5 recovery loader: the part that does not touch hardware. */
#pragma once
#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;

/* Flash map. Only STATE, SLOT and the sector with TP-Link's IMG0 header are ever erased or programmed. */
#define SECTOR      0x1000u
#define LOADER_OFF  0x00d000u
#define STATE_OFF   0x011000u           /* one sector: boot log */
#define SLOT_OFF    0x012000u
#define SLOT_END    0x3ea000u           /* TSS_KEY starts here on 1.0.50+ */
#define SLOT_SIZE   (SLOT_END - SLOT_OFF)

#define IMG_MAGIC   0x35454455u         /* "UDE5" */
#define IMG_BOARD   "re200v5"
#define HDR_SIZE    64u
/* TP-Link's header, in the two forms install() switches between. HDR_STOCK's MD5 covers the whole stock image, HDR_OURS's only
 * the loader area, so the one in place is always true for what is in the flash. */
#define HDR_STOCK   0x010e00u
#define HDR_OURS    0x010e80u
#define TPHDR       0x80u
struct img_hdr { u32 magic; char board[16]; u32 load, entry, len, data_crc, version, kind, koff, klen, ulen, rsv, hdr_crc; };
_Static_assert(sizeof(struct img_hdr) == HDR_SIZE, "hdr");

#define KIND_LINUX  0u
#define KIND_STOCK  1u                  /* TP-Link's untouched program: LZMA at koff in the payload, ulen unpacked */
#define STOCK_LOAD  0x80001000u
#define STOCK_MAX   0x5f0000u
#define LOAD_MIN    0x80100000u         /* above the loader */
#define LOAD_MAX    0x80b00000u         /* below the receive buffer's use at boot, and the stack */
#define MAX_FAILS   3
#define ENTRY_TRY   0x01
#define ENTRY_OK    0x02

/* platform */
int  flash_read(u32 off, void *buf, u32 len);
int  flash_erase_raw(u32 off);                         /* one sector */
int  flash_prog_raw(u32 off, const void *buf, u32 len);
void eth_send(const u8 *frame, u32 len);
u32  now_ms(void);
void say(const char *s);

u32  crc32(u32 crc, const void *p, u32 len);
const char *img_check_hdr(const struct img_hdr *h);
const char *img_check(const u8 *img, u32 len);         /* NULL = good */
int  slot_write(const u8 *img, u32 len);               /* 0 = written and verified */
int  install(const u8 *img, u32 len);                  /* slot_write plus the matching header and boot log */
int  lzma_dec(const u8 *src, u32 slen, u8 *dst, u32 ulen);
int  slot_load(u8 *dst, u32 max, struct img_hdr *h);   /* 0 = payload in dst, CRC good */
int  boot_fails(void);
int  boot_note(u8 what);

extern u8 my_mac[6];
void net_init(u8 *rxbuf, u32 cap);
void net_input(const u8 *f, u32 len);
void net_poll(void);
int  net_busy(void);
extern int net_ready;                                  /* image length once a checked upload is complete */
extern u32 net_last;                                   /* time of last TFTP activity */
