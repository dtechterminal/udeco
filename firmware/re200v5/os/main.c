/* SPDX-License-Identifier: GPL-2.0-or-later */
/* RE200 v5 board side of the single program. Chip access is shared with the recovery loader. */
#define main loader_main
#define NRX 128
#define NTX 256
#define PDMA_BURST (2 << 4)     /* 64 bytes at a time, as stock (0x80100458); the reset value moves 16 */
#define OWN_COPY
#define OWN_ETH
/* A freeze does not end in silence: the processor's own timer, pushed back at every wdt_kick, fires after 10 s without one and leads to exc_c, which
 * notes where the program was. Interrupts are used for nothing else, and this one never returns. */
static int hang_on;
#define HANG_ARM() do { if (hang_on) { u32 c_; __asm__ volatile("mfc0 %0, $9" : "=r"(c_)); c_ += 2875000000u; __asm__ volatile("mtc0 %0, $11\n\tehb" : : "r"(c_)); } } while (0)
#include "../loader/hw.c"
#undef main
#include "app.h"
#include "net.h"
#include "wifi2.h"
#include "wifi5.h"
#include "ap.h"
#include "accel.h"
#include "../agent/proto.h"
#include <stdlib.h>
#include <stdio.h>
#define DATA_OFF 0x3e6000u              /* settings; the only flash written besides one byte in the boot log */
uint8_t my_mac[6];
void *memcpy(void *d, const void *s, size_t n) { return accel & AC_COPY ? copy_words(d, s, n) : copy_bytes(d, s, n); }
void *memset(void *d, int c, size_t n) { return fill_words(d, c, n); }

/* ---- Ethernet, same rings as the loader's ---- */
static u32 eth_full;
void eth_send(const u8 *f, u32 n)
{
	u32 at = 0; u8 *b;
	/* the air can bring more than the 100 Mbit/s of the cable. What does not fit is dropped, as in any switch: waiting would stop both radios. One place stays free: full would look like empty */
	if (n > 2044) return;
	if (!(txr[(txi + 1) % NTX].d2 & txr[txi].d2 & 1u << 31)) { eth_full++; nst.txd++; return; }
	if (accel & AC_TX) { at = (u32)f & 3; b = txb[txi] + at; memcpy(b, f, n); dc_out(b, n); }       /* same place within a word: whole words can be copied */
	else memcpy(UNC(txb[txi]), f, n);
	txr[txi].d1 = PHYS(txb[txi]) + at; txr[txi].d2 = 1 << 30 | n << 16;
	txi = (txi + 1) % NTX;
	__asm__ volatile("sync");
	R(FE + 0x808) = txi;
}
static void stir(u32 v);
static u32 eth_poll(void)               /* takes what waits; tells the hardware about free buffers once per 16 */
{
	u32 k = 0, d = rxr[rxi].d2;
	for (; k < NRX && d >> 31; k++) {
		u32 n = d >> 16 & 0x3fff, c = accel & AC_RX; u8 *b = c ? rxb[rxi] : UNC(rxb[rxi]); if (n > 2048) n = 2048;
		stir(k); if (c) dc_drop(b, n);
		net_input(b, n);
		if (c) dc_drop(b, n);           /* nothing of ours may be written over the next packet */
		rxr[rxi].d2 = 1 << 30; rxi = (rxi + 1) % NRX;
		d = rxr[rxi].d2; if ((k & 15) == 15 || !(d >> 31)) { __asm__ volatile("sync"); R(FE + 0x908) = (rxi + NRX - 1) % NRX; }
	}
	return k;
}

int data_read(u32 o, void *p, u32 n) { return o > DATA_SIZE || n > DATA_SIZE - o ? -1 : flash_read(DATA_OFF + o, p, n); }
int data_erase(u32 o) { return o % SECTOR || o >= DATA_SIZE ? -1 : flash_erase_raw(DATA_OFF + o); }
int data_prog(u32 o, const void *p, u32 n) { return o > DATA_SIZE || n > DATA_SIZE - o ? -1 : flash_prog_raw(DATA_OFF + o, p, n); }
void board_recovery(void) { if (mark_recovery()) say("the boot log takes no more notes: this may start the normal program again\n"); board_restart(); }
void console(const char *s) { say(s); }
static int nocable;
int link_up(void) { if (nocable) return 0; u32 v = R(SW + 0x80); return v >> 29 & 1 ? v >> 4 & 1 ? 100 : 10 : 0; }    /* port 4 is the socket */
int link_full(void) { return R(SW + 0x80) >> 13 & 1; }
/* the switch counts frames in 16 bits, the damaged ones in the upper half: received at e8, sent at 150, from port 0 on. A number below the last one means that they started again */
static void eth_errors(void) { static u32 was[2]; for (int i = 0; i < 2; i++) { u32 v = R(SW + (i ? 0x160 : 0xf8)) >> 16, d = (v - was[i]) & 0xffff; was[i] = v; if (d & 0x8000) d = v; if (i) nst.txe += d; else nst.rxe += d; } }
uint32_t now_us(void) { u32 t = now_ms(); return t * 1000 + frac * 10 / (per_ms / 100); }
void board_restart(void) { eth_stop(); reboot(); for (;;) ; }

static const u8 ledpin[] = { 34, 32, 33, 4, 31, 30, 5 };         /* as LAMP_ in app.h; from the table gpioLedScheme in the stock firmware */
void lights(unsigned m)                 /* active low */
{
	static unsigned was = ~0u;
	if (m == was) return;
	was = m;
	for (u32 i = 0; i < sizeof ledpin; i++) { u32 g = ledpin[i]; R((m >> i & 1 ? 0x640 : 0x630) + g / 32 * 4) = 1u << (g & 31); }
}

/* unique numbers for packet encryption: noise left in RAM at power-on, this unit's calibration, and the time packets arrive */
static u32 pool[4];
static void stir(u32 v) { static u32 k; pool[k & 3] ^= v ^ count(); for (int i = 0; i < 4; i++) { pool[i] += pool[(i + 1) & 3] ^ 0x9e3779b9; pool[i] = pool[i] << 13 | pool[i] >> 19; } k++; }
/* hashed: some of these numbers are seen by everybody and must not lead to the others */
uint32_t rnd32(void) { u32 h[5]; stir(count()); stir(now_ms()); hmac_sha1((const u8 *)"re200v5", 7, (const u8 *)pool, sizeof pool, (u8 *)h); pool[1] ^= h[1]; pool[3] ^= h[2]; return h[0]; }

#define BIGROOM 0x80a00000u     /* 4 MB from here take a new program */
extern char _end[]; static u32 heap;
uint8_t *board_big(uint32_t *cap) { *cap = 0x400000; return (void *)BIGROOM; }
void memory(u32 *t, u32 *u) { *t = 16u << 20; *u = (heap ? heap : (u32)_end) - 0x80000000u; }
/* only decryption uses malloc, one piece at a time */
void *malloc(size_t n) { u32 a = ((u32)_end + 31) & ~31u; if (heap || n > BIGROOM - a) return 0; heap = a + n; return (void *)a; }
void free(void *p) { if (p) heap = 0; }
/* musl keeps errno in per-thread storage, which does not exist here */
static int err; int *__errno_location(void) { return &err; } int *___errno_location(void) { return &err; }

static int radio2; static u8 cal[4096] __attribute__((aligned(4)));
const uint8_t *calibration(void) { radio2 = 1; return cal; }
void board_udelay(u32 us) { udelay(us); }
/* everything not in use off: 5 GHz radio held in reset (GPIO 36 is its reset line), its PCIe port, unused clocks, Ethernet ports without a socket */
void board_lowpower(void)
{
	R(0x60) |= 0x030000c0;          /* pins that switch the outside amplifiers and antennas, as stock does at 0x80101840 */
	R(0x60) |= 1u << 16; gpio_dir(36, 1); R(0x644) = 1u << 4;
	R(0x34) |= 1u << 26; R(0x30) &= ~(1u << 30 | 1u << 29 | 1u << 26 | 1u << 25 | 1u << 22 | 1u << 20 | 1u << 19 | 1u << 17 | 1u << 16);
	for (u32 p = 0; p < 4; p++) mii(p, 0, 0x3900);
}
#ifdef BENCH
/* the programmer's supply is weak: the processor at 3/10 of its speed while a radio calibrates. The clock behind now_ms slows with it, so waits only get longer */
void board_slow(int on) { static u32 was; if (on) { was = R(0x440); kv("clock", was); R(0x440) = (was & ~0xf0fu) | 0xa03; __asm__ volatile("sync"); udelay(20); kv("slow", R(0x440)); say("\n"); } else if (was) { R(0x440) = was; __asm__ volatile("sync"); udelay(20); } }
#else
void board_slow(int on) { (void)on; }
#endif
void board_socket(int on) { mii(4, 0, on ? 0x3300 : 0x3900); }
void board_flush(void) { caches_flush(); }
/* the 5 GHz firmware follows the program in the slot. It is in no RAM: the loader copies it to where the zeroed data goes */
extern char __image_end[];
int board_fw5(u32 o, void *p, u32 n) { u32 at = SLOT_OFF + HDR_SIZE + ((u32)__image_end - LOAD_MIN) + o; return o > SLOT_SIZE || n > SLOT_SIZE || at > SLOT_END || n > SLOT_END - at ? -1 : flash_read(at, p, n); }
/* the program slot: same rules as the loader, header last. Cut off half way, the loader finds nothing to start and waits for a file */
#define SLOT_ROOM (DATA_OFF - SLOT_OFF)
static u32 crc_of(const u8 *p, u32 n);
int image_ok(const u8 *p, u32 n)
{
	struct img_hdr h; if (n < HDR_SIZE + 16 || n > SLOT_ROOM) return 0;
	memcpy(&h, p, HDR_SIZE);
	if (h.magic != IMG_MAGIC || memcmp(h.board, IMG_BOARD, sizeof IMG_BOARD) || h.kind != KIND_LINUX || h.load != LOAD_MIN || h.entry != LOAD_MIN || n - HDR_SIZE != h.len || h.hdr_crc != crc_of(p, HDR_SIZE - 4)) return 0;
	return crc_of(p + HDR_SIZE, n - HDR_SIZE) == h.data_crc;
}
static u32 crc_of(const u8 *p, u32 n)
{
	u32 c = ~0u; for (u32 i = 0; i < n; i++) { c ^= p[i]; for (int k = 0; k < 8; k++) c = c >> 1 ^ (0xedb88320 & -(c & 1)); if (!(i & 0xffff)) wdt_kick(); }
	return ~c;
}
static int slot_put(u32 o, const u8 *p, u32 n) { static u8 b[256]; for (u32 k; n; o += k, p += k, n -= k) { k = 256 - (o & 255); if (k > n) k = n; if (flash_prog_raw(SLOT_OFF + o, p, k) || flash_read(SLOT_OFF + o, b, k) || memcmp(b, p, k)) return -1; wdt_kick(); } return 0; }
void flash_new(const u8 *p, u32 n)
{
	stage(ST_PLANNED);
	if (image_ok(p, n)) for (int tries = 0; tries < 3; tries++) {
		int bad = 0; for (u32 o = 0; o < n && !bad; o += SECTOR) bad = flash_erase_raw(SLOT_OFF + o);
		if (!bad && !slot_put(HDR_SIZE, p + HDR_SIZE, n - HDR_SIZE) && !slot_put(0, p, HDR_SIZE)) break;
		say("writing the program failed\n");
	}
	board_restart();
}
/* what traffic costs: cycles in the parts that took frames. Empty rounds do not count: they are the waiting */
static struct { uint64_t c; u32 n; } load[2], sec[2]; static u32 load_at, sec_at, pc_now, pc_top, spent;
static void load_second(u32 t)
{
	if (t - sec_at < 1000) return;
	u32 d = t - sec_at; uint64_t c = sec[0].c + sec[1].c; pc_now = (u32)(c / 10 / d * 1000 / per_ms); if (pc_now > 100) pc_now = 100; if (pc_now > pc_top) pc_top = pc_now;
	spent += (u32)(c * 1000 / per_ms);
	for (int i = 0; i < 2; i++) load[i].c += sec[i].c, load[i].n += sec[i].n;
	memset(sec, 0, sizeof sec); sec_at = t; eth_errors();
}
u32 board_spent(void) { return spent; }         /* microseconds of work on packets since the start */
void board_load_log(void)
{
	u32 t = now_ms() - load_at; if (!t) t = 1;
	logf_("processor: %lu%% for packets, %lu%% in the busiest second; %lu frames from the air at %lu cycles, %lu from the wire at %lu; %lu dropped: cable full", (unsigned long)((load[0].c + load[1].c) / 10 / t * 1000 / per_ms), (unsigned long)pc_top, (unsigned long)load[0].n, (unsigned long)(load[0].n ? load[0].c * 2 / load[0].n : 0), (unsigned long)load[1].n, (unsigned long)(load[1].n ? load[1].c * 2 / load[1].n : 0), (unsigned long)eth_full); eth_full = 0;
	memset(load, 0, sizeof load); pc_top = 0; load_at = now_ms();
}
/* The black box: the last lines of the log, in memory no start touches. It survives every restart, and a power cut of some seconds with a few bits wrong: the sum of all characters tells the two apart */
#define BOX ((volatile struct box *)0xa0dfc000u)
struct box { u32 magic, pos, not_pos, crash[6], trace[24]; char t[6144]; u32 chip, sum; };
#define BOXMAGIC 0x55424f59u
static void box_put(volatile struct box *b, u32 k, char c) { b->sum += (u8)c - (u8)b->t[k]; b->t[k] = c; }
static int box_whole(volatile struct box *b) { u32 s = 0; if (b->magic != BOXMAGIC || b->not_pos != ~b->pos) return 0; for (u32 i = 0; i < sizeof b->t; i++) s += (u8)b->t[i] * 1u; return s == b->sum; }
void board_box(const char *p)
{
	volatile struct box *b = BOX; if (!hang_on) return;       /* not before the last run's have been read */
	u32 k = b->pos % sizeof b->t; for (; *p; p++) { box_put(b, k, *p); k = (k + 1) % sizeof b->t; } box_put(b, k, 0); b->pos = k; b->not_pos = ~k;
}
#define CHIP_RUNS 0x35c5a101u
#define CHIP_OFF 0x35c5a100u
int board_chip5(int run) { volatile struct box *b = BOX; if (run >= 0) b->chip = run ? CHIP_RUNS : CHIP_OFF; return b->chip != CHIP_OFF; }
static u32 why_reset;
void board_box_open(void)               /* tells what the last run left, then starts anew */
{
	volatile struct box *b = BOX; static char o[4000]; char at[330] = ""; u32 n = 0;
	if (!box_whole(b)) { b->chip = CHIP_OFF; logf_("before: power was off (reset cause %lx)", (unsigned long)why_reset); }
	else {
		logf_("before: restart without power loss, reset cause %lx%s", (unsigned long)why_reset, why_reset & 2 ? ", by the watchdog" : "");
		if (b->crash[1]) {
			char l[260]; int k = 0; l[0] = 0; snprintf(at, sizeof at, "%s, cause %08lx at %08lx, from %08lx, address %08lx", (b->crash[0] & 0x7c) ? "CRASHED" : "FROZEN for 10 s", (unsigned long)b->crash[0], (unsigned long)b->crash[1], (unsigned long)b->crash[4], (unsigned long)b->crash[2]);
			for (int i = 0; i < 24 && b->trace[i]; i++) k += sprintf(l + k, " %lx", (unsigned long)b->trace[i]); snprintf(at + strlen(at), sizeof at - strlen(at), ", on the stack%s", l);
		}
		for (u32 i = sizeof b->t - sizeof o + 1; i < sizeof b->t; i++) { char c = b->t[(b->pos + i) % sizeof b->t]; if (c) o[n++] = c; }
		o[n] = 0; char *p = strchr(o, '\n'); for (p = p ? p + 1 : o; *p;) { char *e = strchr(p, '\n'); if (e) *e = 0; if (strncmp(p, "before", 6)) logf_("before: %s", p); if (!e) break; p = e + 1; }
		logf_("before: it ended with reset cause %lx%s%s%s", (unsigned long)why_reset, why_reset & 2 ? ", by the watchdog" : "", *at ? ", " : "", at);          /* last, or the lines above push it out of the log */
	}
	for (u32 i = 0; i < 6; i++) b->crash[i] = 0; for (u32 i = 0; i < 24; i++) b->trace[i] = 0;
	for (u32 i = 0; i < sizeof b->t; i++) b->t[i] = 0;
	b->sum = 0; b->pos = 0; b->not_pos = ~0u; b->magic = BOXMAGIC;
	hang_on = 1; wdt_kick();
	__asm__ volatile("mfc0 $8, $12\n\tli $9, 0x8001\n\tor $8, $8, $9\n\tmtc0 $8, $12\n\tehb" : : : "$8", "$9");
}
static void crashed(void)
{
	extern char __bss_start[]; volatile struct box *b = BOX; int k = 0; for (int i = 0; i < 6; i++) b->crash[i] = crash_at[i];
	u32 s = crash_at[5] & ~3u; for (int i = 0; i < 2000 && k < 24 && s >= 0x80e00000u && s < 0x80eff000u; i++, s += 4) { u32 v = *(u32 *)s; if (v > 0x80100000u && v < (u32)__bss_start && !(v & 3)) b->trace[k++] = v; }
	stage(ST_CRASH);
}
void idle(void)
{
	static u32 at; static int inside; u32 t = now_ms();
	wdt_kick(); if (inside) return;
	inside = 1;
	u32 c0 = count(), k = wifi2_frames + wifi5_frames; if (radio2) { wifi2_poll(); wifi5_poll(); ap_work(); }
	u32 c1 = count(); k = wifi2_frames + wifi5_frames - k; if (k) { sec[0].c += c1 - c0; sec[0].n += k; }
	k = eth_poll(); if (k) { sec[1].c += count() - c1; sec[1].n += k; }
	load_second(t);
	static int rs, rc; if (R(0xc14) & 1) {
		int c = R(0xc00) & 0xff; rs = c == rc ? rs + 1 : 1; rc = c; if (rs == 3) { rs = 0;
			if (c == 'R') { say("to recovery\n"); board_recovery(); }
#ifdef BENCH
			if (c == 'C') { nocable ^= 1; say(nocable ? "cable: pretend it is out\n" : "cable: as it is\n"); }
			if (c == 'F') app_factory();
			if (c == 'B') { board_load_log(); bench(); }
			if (c == 'P') { extern int wlan_parked; wlan_parked ^= 1; say(wlan_parked ? "parked\n" : "radios may start\n"); } if (c == '5') wlan_five_key(0); if (c >= 'X' && c <= 'Z') wlan_five_key(c - 'W');          /* 5 GHz: link only, firmware too, everything, off */
			if ((c >= '0' && c <= '6' && c != '5') || c == 'D') {           /* accelerations. 0: all off or back to normal; 1 to 4, D (in place), 6 (AES engine): one of them */
				u32 b = c == '0' ? 0 : c == 'D' ? AC_DECAP : 1u << (c - '1'); accel = b ? accel ^ b : accel ? 0 : ACCEL; caches_flush();
				if (accel & AC_AES) { if (!aes_engine && aes_hw_start()) accel &= ~AC_AES; } else aes_engine = 0;
				kv("bench: accelerations in use", accel); say("\n"); board_load_log();
			}
			if (c == 'E') { for (int i = 0x100; i < 0x180; i += 32) logf_("eth %03x: %08lx %08lx %08lx %08lx %08lx %08lx %08lx %08lx", i, (unsigned long)R(0x110000 + i), (unsigned long)R(0x110004 + i), (unsigned long)R(0x110008 + i), (unsigned long)R(0x11000c + i), (unsigned long)R(0x110010 + i), (unsigned long)R(0x110014 + i), (unsigned long)R(0x110018 + i), (unsigned long)R(0x11001c + i)); logf_("eth engine: rx %08lx %08lx, sdm %08lx %08lx %08lx %08lx %08lx, 9c %08lx", (unsigned long)R(0x100a04), (unsigned long)R(0x100a28), (unsigned long)R(0x100c00), (unsigned long)R(0x100d00), (unsigned long)R(0x100d04), (unsigned long)R(0x100d08), (unsigned long)R(0x100d10), (unsigned long)R(0x11009c)); }     /* the switch's packet counters */
			if (c == 'W') { app_always(!app_mode()); app_save(); say("always extender switched\n"); }
#endif
		} }
	inside = 0; if (t - at < 10) return;
	inside = 1; at = t; if (radio2) ap_tick(); net_timer(wan_air ? uplink.st == UP_ON : link_up()); app_buttons(reset_held(), !(R(0x624) & 1u << (38 - 32))); inside = 0;
}

void main(void)
{
	on_crash = crashed;
	per_ms = R(0x10) & 1 << 6 ? 290000 : 287500; last_cnt = count();
	wdt_start(60000); vectors(); pins();
	for (u32 i = 0; i < sizeof ledpin; i++) gpio_dir(ledpin[i], 1);
	gpio_dir(G_RESET, 0); gpio_dir(38, 0);
	say("\nudeco for RE200 v5, single program, build " BUILD "\n");
	why_reset = R(0x38); kv("reset cause", why_reset); R(0x38) = R(0x38); kv("after clearing", R(0x38)); say("\n");
	for (u32 a = 0x80a00000u; a < 0x80c00000u; a += 4) stir(*(u32 *)a);
	flash_read(0x3ff000, cal, sizeof cal); for (u32 i = 0; i < sizeof cal; i += 4) stir(*(u32 *)(void *)(cal + i));
	if (flash_read(0x3fe000, my_mac, 6) || my_mac[0] & 1 || !(my_mac[0] | my_mac[1] | my_mac[2]) || !(my_mac[3] | my_mac[4] | my_mac[5])) { u32 r = pool[1]; my_mac[0] = 2; my_mac[1] = 0x20; memcpy(my_mac + 2, &r, 4); say("no address in flash: using a made-up one\n"); }
	eth_init();
	if (accel & AC_AES) aes_hw_start();
	app_run();
}
