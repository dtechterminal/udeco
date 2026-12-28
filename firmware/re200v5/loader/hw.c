/* SPDX-License-Identifier: GPL-2.0-or-later */
/* MT7628K hardware side of the RE200 v5 loader.
 * Switch, PHY, GPIO and clock values: read out of the stock v5 firmware (2021-04-08).
 * SPI and packet DMA registers: Linux spi-mt7621.c and mtk_eth_soc.
 * Run on a unit 2026-12-26: start, flash reads, Ethernet. */
#include "core.h"
#include <string.h>

#define R(a)  (*(volatile u32 *)(0xb0000000u + (a)))
#define UNC(p) ((void *)(((u32)(p) & 0x1fffffff) | 0xa0000000u))
#define PHYS(p) ((u32)(p) & 0x1fffffff)

#ifndef OWN_COPY          /* the main program has faster ones */
void *memcpy(void *d, const void *s, size_t n) { u8 *a = d; const u8 *b = s; while (n--) *a++ = *b++; return d; }
void *memset(void *d, int c, size_t n) { u8 *a = d; while (n--) *a++ = c; return d; }
#endif
int memcmp(const void *x, const void *y, size_t n) { const u8 *a = x, *b = y; for (; n--; a++, b++) if (*a != *b) return *a - *b; return 0; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

/* serial: the speed is left as TP-Link's bootloader set it */
static void putch(char c) { for (u32 i = 0; i < 200000 && !(R(0xc14) & 0x20); i++) ; R(0xc00) = c; }
void say(const char *s) { for (; *s; s++) { if (*s == '\n') putch('\r'); putch(*s); } }
static void sayn(u32 v) { char b[11]; int i = 10; b[10] = 0; do b[--i] = '0' + v % 10; while (v /= 10); say(b + i); }

/* CP0 count runs at half the CPU clock: 575 MHz with a 25 MHz crystal, else 580 */
static u32 per_ms, last_cnt, ms, frac;
static u32 count(void) { u32 v; __asm__ volatile("mfc0 %0, $9" : "=r"(v)); return v; }
u32 now_ms(void)
{
	u32 c = count(), d = c - last_cnt;
	last_cnt = c;
	frac += d % per_ms; ms += d / per_ms;
	if (frac >= per_ms) { frac -= per_ms; ms++; }
	return ms;
}
static void udelay(u32 us) { u32 s = count(), n = us * (per_ms / 1000); while (count() - s < n) ; }

/* GPIO (stock numbering). LEDs are taken as active low, as on the v4: unverified. */
#define G_RESET 37
#define G_POWER 34
static void pins(void)
{
	static const u32 t[][3] = {
#include "pins.h"
	};
	for (u32 i = 0; i < sizeof t / sizeof *t; i++)
		R(t[i][0]) = (R(t[i][0]) & ~t[i][1]) | (t[i][1] & t[i][2]);
}
static void gpio_dir(int g, int o) { u32 a = 0x600 + g / 32 * 4, b = 1u << (g & 31); if (o) R(a) |= b; else R(a) &= ~b; }
static void led(int on) { R(on ? 0x644 : 0x634) = 1u << (G_POWER - 32); }
static int reset_held(void) { return !(R(0x624) & 1u << (G_RESET - 32)); }

/* watchdog: 1 ms ticks, as Linux's mt7621_wdt, which takes it over */
static void wdt_stop(void) { R(0x120) &= ~0x80u; }
static void wdt_start(u32 msec) { wdt_stop(); R(0x120) = 1000u << 16; R(0x124) = msec; R(0x120) |= 0x80; R(0x100) = 1 << 9; }
#ifndef HANG_ARM
#define HANG_ARM()
#endif
static void wdt_kick(void) { R(0x100) = 1 << 9; HANG_ARM(); }

/* SPI NOR on chip select 0, half duplex; at most 4 command bytes, 32 out, 32 in */
static int spi_idle(void) { for (u32 i = 0; i < 1000000; i++) if (!(R(0xb00) & 1 << 16)) return 0; return -1; }
static int spi(const u8 *cmd, u32 cn, const u8 *o, u32 on, u8 *in, u32 in_n)
{
	u32 op = 0, m, r;

	if (spi_idle())
		return -1;
	m = R(0xb28);
	m |= 7u << 29 | 1 << 2;
	m &= ~(1u << 10 | 0xfffu << 16 | 7u << 3);
	R(0xb28) = m | 8u << 16;                /* bus clock / 10, about 19 MHz */
	R(0xb38) = 1;
	for (u32 i = 0; i < cn; i++)
		op = op << 8 | cmd[i];
	R(0xb04) = op;
	for (u32 i = 0; i < on; i += 4) {
		u32 w = 0;
		for (u32 k = 0; k < 4 && i + k < on; k++)
			w |= (u32)o[i + k] << 8 * k;
		R(0xb08 + i) = w;
	}
	R(0xb2c) = (cn * 8) << 24 | (in_n * 8) << 12 | on * 8;
	R(0xb00) |= 1 << 8;
	r = spi_idle();
	for (u32 i = 0; i < in_n; i++)
		in[i] = R(0xb08 + (i & ~3u)) >> 8 * (i & 3);
	R(0xb38) = 0;
	return r;
}
static int nor_ready(u32 limit)
{
	u8 c = 5, s = 1;
	for (u32 t0 = now_ms(); now_ms() - t0 < limit;)
		if (!spi(&c, 1, 0, 0, &s, 1) && !(s & 1))
			return 0;
	return -1;
}
static int nor_wren(void)
{
	u8 c = 6, s = 0, r = 5;
	return spi(&c, 1, 0, 0, 0, 0) || spi(&r, 1, 0, 0, &s, 1) || !(s & 2);
}
int flash_read(u32 off, void *buf, u32 len)
{
	u8 *p = buf;
	if (off > 0x400000 || len > 0x400000 - off)
		return -1;
	for (u32 n; len; len -= n, off += n, p += n) {
		u8 c[4] = { 3, off >> 16, off >> 8, off };
		n = len < 32 ? len : 32;
		if (spi(c, 4, 0, 0, p, n))
			return -1;
	}
	return 0;
}
int flash_erase_raw(u32 off)
{
	u8 c[4] = { 0x20, off >> 16, off >> 8, off };
	led(off >> 14 & 1);
	wdt_kick();
	return nor_wren() || spi(c, 4, 0, 0, 0, 0) || nor_ready(3000) ? -1 : 0;
}
int flash_prog_raw(u32 off, const void *buf, u32 len)
{
	const u8 *p = buf;
	for (u32 n; len; len -= n, off += n, p += n) {
		u8 c[4] = { 2, off >> 16, off >> 8, off };
		n = 32 - (off & 31);            /* never crosses a 256-byte page */
		if (n > len)
			n = len;
		if (nor_wren() || spi(c, 4, p, n, 0, 0) || nor_ready(100))
			return -1;
	}
	return 0;
}

/* Ethernet: stock switch and PHY setup, then one small PDMA ring each way. Unlike stock, VLAN tags pass through the switch: every frame gets an outer tag 1 on the way in, which is taken off on the way out (0x14, 0x98, 0xe4). */
struct dma { volatile u32 d1, d2, d3, d4; };
#ifndef NRX
#define NRX 16
#define NTX 4
#endif
#ifndef PDMA_BURST
#define PDMA_BURST 0
#endif
static struct dma rxr_[NRX] __attribute__((aligned(32))), txr_[NTX] __attribute__((aligned(32)));
static u8 rxb[NRX][2048] __attribute__((aligned(32))), txb[NTX][2048] __attribute__((aligned(32)));
static struct dma *rxr, *txr;
static u32 rxi, txi;
#define FE 0x100000
#define SW 0x110000
static void mii(u32 phy, u32 reg, u32 v)
{
	for (u32 t0 = now_ms(); (R(SW + 0xc4) & 1) && now_ms() - t0 < 10;) ;
	R(SW + 0xc0) = v << 16 | reg << 8 | phy | 0x2000;
	for (u32 t0 = now_ms(); !(R(SW + 0xc4) & 1) && now_ms() - t0 < 10;) ;
}
static u32 mii_r(u32 phy, u32 reg)
{
	for (u32 t0 = now_ms(); (R(SW + 0xc4) & 3) && now_ms() - t0 < 10;) ;
	R(SW + 0xc0) = reg << 8 | phy | 0x4000;
	for (u32 t0 = now_ms(); !(R(SW + 0xc4) & 2) && now_ms() - t0 < 10;) ;
	return R(SW + 0xc4) >> 16;
}
/* DMA off, then wait until it is idle */
static void eth_stop(void)
{
	R(FE + 0xa04) &= ~5u;
	for (u32 t0 = now_ms(); (R(FE + 0xa04) & 0xa) && now_ms() - t0 < 100;) ;
}
static void sw_init(void)
{
	static const u32 sw[][2] = { {0x08,0xc8a07850},{0x14,0x7f5555},{0x50,0x2001},{0x90,0x7f7f},{0x98,0x7f7f},{0xcc,0x2500c},
		{0x9c,0x8a301},{0x8c,0x2404040},{0xc8,0x3f502b28},{0x110,0x7d000000},{0xe4,0x7f},{0x84,0} };
	static const u16 port[][2] = { {31,0x8000},{0,0x3100},{13,7},{14,0x3c},{13,0x4007},{14,0},{30,0xa000},{31,0xa000},{16,0x606},
		{23,0xf0e},{24,0x1610},{30,0x1f15},{28,0x6111} };
	static const u16 afe[][2] = { {31,0x5000},{19,0x4a},{20,0x15a},{21,0xee},{22,0x33},{23,0x20a},{24,0},{25,0x24a},{26,0x35a},
		{27,0x2ee},{28,0x233},{29,0xa},{30,0},{31,0x4000},{29,0xd},{30,0x500} };
	u32 i;

	eth_stop();
	R(0x34) |= 5 << 21; udelay(1000); R(0x34) &= ~(5u << 21); udelay(1000);     /* frame engine and switch together: the engine alone leaves reception dead after the bootloader's TFTP */
	R(0x3c) &= ~0x1f0000u;                                                       /* all five PHYs on */
	R(0x34) |= 1 << 24; udelay(200); R(0x34) &= ~(1u << 24); udelay(200);       /* PHY reset */
	for (i = 0; i < sizeof sw / sizeof *sw; i++)
		R(SW + sw[i][0]) = sw[i][1];
	mii(0, 31, 0x2000); mii(0, 26, 0x20);
	for (u32 p = 0; p < 5; p++) {
		for (i = 0; i < sizeof port / sizeof *port; i++)
			mii(p, port[i][0], port[i][1]);
		mii(p, 4, mii_r(p, 4) | 0x400);
		mii(p, 31, 0x2000); mii(p, 26, 0);
	}
	for (i = 0; i < sizeof afe / sizeof *afe; i++)
		mii(0, afe[i][0], afe[i][1]);
}
static void dma_init(void)
{
	u32 i;

	R(FE + 0xa04) &= ~5u;                                                        /* DMA off, then wait */
	for (u32 t0 = now_ms(); (R(FE + 0xa04) & 0xa) && now_ms() - t0 < 100;) ;
	rxr = UNC(rxr_); txr = UNC(txr_); rxi = txi = 0;
	for (i = 0; i < NRX; i++) { rxr[i].d1 = PHYS(rxb[i]); rxr[i].d2 = 1u << 30; rxr[i].d3 = rxr[i].d4 = 0; }
	for (i = 0; i < NTX; i++) { txr[i].d1 = PHYS(txb[i]); txr[i].d2 = 3u << 30; txr[i].d3 = txr[i].d4 = 0; }
	R(FE + 0x800) = PHYS(txr_); R(FE + 0x804) = NTX; R(FE + 0x808) = 0;
	R(FE + 0x900) = PHYS(rxr_); R(FE + 0x904) = NRX; R(FE + 0x908) = NRX - 1;
	R(FE + 0xa08) = 1 | 1 << 16;
	R(FE + 0xa28) = 0;
	R(FE + 0xc0c) = my_mac[2] << 24 | my_mac[3] << 16 | my_mac[4] << 8 | my_mac[5];
	R(FE + 0xc10) = my_mac[0] << 8 | my_mac[1];
	R(FE + 0xa04) = PDMA_BURST | 1 << 6 | 1 | 1 << 2;                                         /* write back, TX and RX on */
}
static void eth_init(void) { sw_init(); dma_init(); }
#ifndef OWN_ETH
void eth_send(const u8 *f, u32 n)
{
	u32 t0 = now_ms();
	while (!(txr[(txi + 1) % NTX].d2 & txr[txi].d2 & 1u << 31))     /* one stays free: full would look like empty */
		if (now_ms() - t0 > 50)
			return;
	memcpy(UNC(txb[txi]), f, n);
	txr[txi].d2 = 1 << 30 | n << 16;
	txi = (txi + 1) % NTX;
	__asm__ volatile("sync");
	R(FE + 0x808) = txi;
}
static void eth_poll(void)
{
	u32 d = rxr[rxi].d2;
	if (!(d & 1u << 31))
		return;
	net_input(UNC(rxb[rxi]), d >> 16 & 0x3fff);
	rxr[rxi].d2 = 1 << 30;
	__asm__ volatile("sync");
	R(FE + 0x908) = rxi;
	rxi = (rxi + 1) % NRX;
}
#else
static u32 eth_poll(void);
#endif

#define CACHE(op, a) __asm__ volatile("cache %0, 0(%1)" : : "i"(op), "r"(a))
static void caches_flush(void)          /* by index; loops past the real size, which is harmless */
{
	for (u32 a = 0x80000000u; a < 0x80010000u; a += 32) CACHE(1, a);        /* D: write back, invalidate */
	__asm__ volatile("sync");
	for (u32 a = 0x80000000u; a < 0x80010000u; a += 32) CACHE(0, a);        /* I: invalidate */
	__asm__ volatile("ehb");
}
static void reboot(void) { wdt_stop(); R(0x34) = 1; for (;;) ; }

/* a crash prints where it happened and restarts, instead of hanging */
static void hex(u32 v) { for (int i = 28; i >= 0; i -= 4) putch("0123456789abcdef"[v >> i & 15]); }
static void kv(const char *k, u32 v) { say(k); putch('='); hex(v); putch(' '); }
#define CP0(r, s) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #s : "=r"(v_)); v_; })

static void (*on_crash)(void);           /* set by the main program */
static u32 crash_at[6];                 /* cause, epc, bad address, status, return address, stack */
__attribute__((used)) void exc_c(u32 cause, u32 epc, u32 bad, u32 status, u32 ra, u32 sp)
{
	crash_at[0] = cause; crash_at[1] = epc; crash_at[2] = bad; crash_at[3] = status; crash_at[4] = ra; crash_at[5] = sp;
	say("\n!! EXCEPTION "); kv("cause", cause); kv("epc", epc); kv("badvaddr", bad); kv("status", status);
	kv("errorepc", CP0(30, 0)); kv("cacheerr", CP0(27, 0)); say("\n");
	if (on_crash) { void (*f)(void) = on_crash; on_crash = 0; f(); }
	for (u32 i = 0; i < 50000000; i++) __asm__ volatile("nop");
	reboot();
}
__asm__(".set push\n.set noreorder\n.set noat\n.globl exc_s\nexc_s: mfc0 $4,$13\nmfc0 $5,$14\nmfc0 $6,$8\nmfc0 $7,$12\n"
	"move $27,$29\nla $29,0x80fdffe0\nsw $31,16($29)\nsw $27,20($29)\nla $25,exc_c\njr $25\nnop\n.set pop\n");
extern void exc_s(void);
static void vectors(void)
{
	static const u16 v[] = { 0, 0x100, 0x180, 0x200 };
	for (u32 i = 0; i < 4; i++) {
		volatile u32 *p = (volatile u32 *)(0xa0000000u + v[i]);
		u32 a = (u32)exc_s;
		p[0] = 0x3c1a0000 | a >> 16; p[1] = 0x375a0000 | (a & 0xffff); p[2] = 0x03400008; p[3] = 0;
	}
	caches_flush();
}

static u32 spi_cfg, spi_cs;
/* Hand over to TP-Link's own program. No flash writes here: it has no way to report that it is healthy. */
static void stock_boot(const struct img_hdr *h)
{
	const u8 *k = (const u8 *)0x80600000u;

	say("starting TP-Link's firmware\n");
	if (lzma_dec(k + h->koff, h->klen, (u8 *)STOCK_LOAD, h->ulen)) { say("cannot unpack it\n"); return; }
	spi_idle();
	R(0xb28) = spi_cfg; R(0xb38) = spi_cs;
	led(1);
	wdt_stop();
	caches_flush();
	((void (*)(u32, u32, u32, u32))STOCK_LOAD)(0, 0, 0, 0);
	reboot();
}

static void try_boot(void)
{
	struct img_hdr h;

	if (flash_read(SLOT_OFF, &h, HDR_SIZE) || img_check_hdr(&h)) { say("no valid image\n"); return; }
	wdt_kick();
	if (h.kind == KIND_STOCK) {
		if (slot_load((u8 *)0x80600000u, LOAD_MAX - 0x80600000u, &h)) say("image damaged\n"); else stock_boot(&h);
		return;
	}
	if (slot_load((u8 *)h.load, LOAD_MAX - h.load, &h)) { say("image damaged\n"); return; }
	if (boot_note(ENTRY_TRY)) { say("cannot write the boot log\n"); return; }
	sw_init();                              /* Linux has no driver for the switch: it uses this setup */
	say("starting image, version "); sayn(h.version); say("\n");
	wdt_start(60000);
	caches_flush();
	((void (*)(u32, u32, u32, u32))h.entry)(0, 0, 0, 0);
	reboot();
}

/* limit: 0 = stay; else give up after this many ms without an upload */
static void recovery(u32 limit)
{
	u8 *buf = (u8 *)0x80200000u;
	u32 start = now_ms();

	wdt_start(60000);
	say("recovery: tftp -m binary 192.168.0.254 (or 169.254.55.90) -c put udeco-re200v5.bin\n");
	eth_init();
	net_init(buf, SLOT_SIZE);
	for (;;) {
		wdt_kick();
		eth_poll();
		if (limit && !net_busy() && now_ms() - start > limit) { eth_stop(); return; }
		net_poll();
		led(now_ms() / 150 & 1);
		if (net_ready) {
			u32 t0 = now_ms();
			while (now_ms() - t0 < 200) ;   /* let the last ACK out */
			eth_stop();
			say("writing, do not unplug\n");
			if (!install(buf, net_ready)) { say("done\n"); reboot(); }
			say("write failed, send it again\n");
			eth_init();
			net_init(buf, SLOT_SIZE);
			start = now_ms(); limit = 0;
		}
		if (now_ms() - net_last > 300000 && now_ms() - start > 300000) {        /* nobody came: give the image another try */
			eth_stop();
			try_boot();
			eth_init();
			net_init(buf, SLOT_SIZE);
			start = now_ms();
		}
	}
}

void main(void)
{
	u32 held = 0;
	struct img_hdr h;

	per_ms = R(0x10) & 1 << 6 ? 290000 : 287500;
	last_cnt = count();
	spi_cfg = R(0xb28); spi_cs = R(0xb38);
	vectors();
	pins();
	gpio_dir(G_POWER, 1); gpio_dir(G_RESET, 0); led(1);
	say("\nudeco RE200 v5 loader\n");
	udelay(1000);
	for (int i = 0; i < 20; i++) { held += reset_held(); udelay(5000); }
	if (held == 20)
		say("reset held\n");
	else if (!flash_read(SLOT_OFF, &h, HDR_SIZE) && !img_check_hdr(&h) && h.kind == KIND_STOCK) {
		/* a short window for an upload, then stock; none if the watchdog had to end the last attempt */
		if (!(R(0x38) & 2))
			recovery(15000);
		try_boot();
	} else if (boot_fails() >= MAX_FAILS)
		say("too many failed starts\n");
	else
		try_boot();
	recovery(0);
}
