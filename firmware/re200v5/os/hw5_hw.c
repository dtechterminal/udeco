/* SPDX-License-Identifier: ISC */
/* MT7663 bring-up and transport, after Linux's mt76 driver (mt7615/ and mt76_connac_mcu.c: Copyright MediaTek Inc., Ryder Lee, Roy Luo, Felix Fietkau, Lorenzo Bianconi, ISC).
 * PCIe host: register meanings from Linux's pci-mt7620.c and phy-mt7621-pci.c; the PHY values are what the stock v5 firmware sets for the MT7628. */
#include <stdio.h>
#include "hw5_hw.h"
#include "wifi2.h"
#include "net.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define BIT(n) (1u << (n))
#define X(v) ((unsigned long)(v))

/* ---- access ---- */
#ifdef HW5_SIM                          /* tests/hw5sim.c, 32 bit */
u32 sim_sr(u32 a); void sim_sw(u32 a, u32 v); u32 sim_br(u32 a); void sim_bw(u32 a, u32 v);
#define sr sim_sr
#define sw sim_sw
#define br sim_br
#define bw sim_bw
#define UNC(p) ((void *)(p))
#define PHYS(p) ((u32)(p))
#define SYNC() ((void)0)
static int map_window(void) { return 0; }
#else
static u32 sr(u32 a) { return *(volatile u32 *)(0xb0000000u + a); }             /* the MT7628 itself */
static void sw(u32 a, u32 v) { *(volatile u32 *)(0xb0000000u + a) = v; }
static u32 br(u32 a) { return *(volatile u32 *)(0xc0000000u + a); }             /* the MT7663 through the window */
static void bw(u32 a, u32 v) { *(volatile u32 *)(0xc0000000u + a) = v; }
#define UNC(p) ((void *)(((u32)(p) & 0x1fffffff) | 0xa0000000u))
#define PHYS(p) ((u32)(p) & 0x1fffffff)
#define SYNC() __asm__ volatile("sync")
#define GET0(r, s) ({ u32 v_; __asm__ volatile("mfc0 %0, $" #r ", " #s : "=r"(v_)); v_; })
#define SET0(r, v) __asm__ volatile("mtc0 %0, $" #r "\n\tehb" : : "r"(v))
/* The PCIe window starts at 512 MB, just past what KSEG1 reaches: one TLB entry puts its first 2 MB at 0xc0000000, uncached. Nothing else here uses the TLB; whatever the bootloader left is cleared first, two entries for one address would be a machine check */
static int map_window(void)
{
	u32 n = (GET0(16, 1) >> 25 & 63) + 1;
	if ((GET0(16, 0) >> 7 & 7) != 1) return -1;
	SET0(6, 0); SET0(5, 0); SET0(2, 0); SET0(3, 0);
	for (u32 i = 0; i < n; i++) { SET0(10, 0x80000000u + (i << 13)); SET0(0, i); __asm__ volatile("tlbwi\n\tehb"); }
	SET0(5, 0x1fe000); SET0(10, 0xc0000000u);       /* 1 MB pages; page number, uncached, writable, valid, global */
	SET0(2, 0x20000000u >> 6 | 0x17); SET0(3, 0x20100000u >> 6 | 0x17); SET0(0, 0); __asm__ volatile("tlbwi\n\tehb");
	SET0(5, 0); SET0(6, 1);
	return 0;
}
#endif
static int mapped, running, dead, misses, seq, settled;         /* settled: the start is over, the main loop polls */
static u32 left;                        /* what init may still wait, in 0.1 ms: the watchdog bites after 60 s */
int hw5_level = HW5_LEVEL, hw5_fw;

u32 hw5_rr(u32 a) { if (!mapped) return ~0u; if (a < 0x100000) return br(a); bw(0x700c, a & 0xffff0000u); return br(0x90000 + (a & 0xffff)); }
void hw5_wr(u32 a, u32 v) { if (!mapped) return; if (a < 0x100000) { bw(a, v); return; } bw(0x700c, a & 0xffff0000u); bw(0x90000 + (a & 0xffff), v); }
#define rr hw5_rr
#define wr hw5_wr
static void rmw(u32 a, u32 clr, u32 set) { wr(a, (rr(a) & ~clr) | set); }
static void srmw(u32 a, u32 clr, u32 set) { sw(a, (sr(a) & ~clr) | set); }
static int tick(void) { if (!left) return 0; left--; board_udelay(100); return 1; }
static void nap(u32 ms) { for (ms *= 10; ms && tick(); ms--) ; }
static int until(u32 a, u32 m, u32 v, u32 ms) { for (ms *= 10; (rr(a) & m) != v; ms--) if (!ms || !tick()) return 0; return 1; }
struct un { u32 v; } __attribute__((packed));
static void cp(u8 *d, const u8 *s, u32 n) { for (; n >= 4; n -= 4, d += 4, s += 4) *(volatile u32 *)(void *)d = ((const struct un *)s)->v; while (n--) *(volatile u8 *)d++ = *s++; }

/* registers, names as in mt7615/regs.h */
#define HW_REV 0x2000
#define HW_CHIPID 0x2008
#define PDMA_BUSY 0x4168
#define MCU2HOST_STATUS 0x41f0
#define MCU2HOST_ENABLE 0x41f4
#define INT_SOURCE 0x4200
#define INT_MASK 0x4204
#define GLO_CFG 0x4208
#define RST_IDX 0x420c
#define DELAY_INT 0x4210
#define TX_RING(n) (0x4300 + (n) * 16)
#define RX_RING(n) (0x4400 + (n) * 16)
#define SHDL(o) (0x6000 + (o))
#define LPCTL 0x7000
#define PSE_PG_INFO 0xc194
#define IRQ_SEL4 0xc0010
#define CONN_MISC 0xc1140
#define FW_RDY BIT(2)
#define IRQ_ENABLE 0xf0188
#define DOORBELL 0xf1484
#define EFUSE 0x78011000u

/* ---- PCIe host in the MT7628 ---- */
#define RSTCTL 0x34
#define CLKCFG1 0x30
#define GPIOMODE 0x60
#define PCIE BIT(26)                    /* in both */
#define PERST_GPIO BIT(16)              /* in GPIOMODE: 0 = the pin is the port's reset output, 1 = GPIO 36 */
#define RC 0x140000
#define PORT 0x142000
#define PPHY 0x149000
static void cfg_at(int bus, u32 o) { sw(RC + 0x20, BIT(31) | (o & 0xf00) << 16 | (u32)bus << 16 | (o & 0xfc)); }
static u32 cfg_r(int bus, u32 o) { cfg_at(bus, o); return sr(RC + 0x24); }
static void cfg_w(int bus, u32 o, u32 v) { cfg_at(bus, o); sw(RC + 0x24, v); }
static void dump_rc(void)
{
	logf_("wifi5: reset %lx clock %lx pins %lx, port %lx status %lx", X(sr(RSTCTL)), X(sr(CLKCFG1)), X(sr(GPIOMODE)), X(sr(RC)), X(sr(PORT + 0x50)));
	logf_("wifi5: phy %lx %lx %lx %lx %lx, bridge %lx %lx", X(sr(PPHY)), X(sr(PPHY + 0x400)), X(sr(PPHY + 0x490)), X(sr(PPHY + 0x498)), X(sr(PPHY + 0x4bc)), X(cfg_r(0, 0)), X(cfg_r(0, 4)));
}
static int told;
static void last_words(const u8 *b, u32 n)      /* what the chip's firmware writes when it dies (event f0): text */
{
	char t[121]; u32 k = 0; if (n < 29 || *(const u32 *)(const void *)b >> 29 != 7 || b[20] != 0xf0 || told >= 24) return;
	for (u32 i = 28; i < n && k < sizeof t - 1; i++) if (b[i] >= 32 && b[i] < 127) t[k++] = b[i];
	t[k] = 0; if (k > 3) { told++; logf_("wifi5: chip says: %s", t); }
}
static void waiting(void); void hw5_queues(void);
static void dump(void)
{
	static const u16 r[] = { TX_RING(0), TX_RING(1), TX_RING(2), TX_RING(4), TX_RING(5), TX_RING(15), RX_RING(0), RX_RING(1) };
	logf_("wifi5: chip %lx rev %lx misc %lx own %lx top %lx", X(rr(HW_CHIPID)), X(rr(HW_REV)), X(rr(CONN_MISC)), X(rr(LPCTL)), X(rr(0x1134)));
	logf_("wifi5: dma %lx irq %lx mcu %lx busy %lx pages %lx", X(rr(GLO_CFG)), X(rr(INT_SOURCE)), X(rr(MCU2HOST_STATUS)), X(rr(PDMA_BUSY)), X(rr(PSE_PG_INFO))); hw5_queues();
	for (u32 i = 0; i < sizeof r / sizeof *r; i++) logf_("wifi5: ring %x: at %lx, %lu entries, ours %lu, chip's %lu", r[i], X(rr(r[i])), X(rr(r[i] + 4)), X(rr(r[i] + 8)), X(rr(r[i] + 12)));
	waiting();
}
static void phy_up(void)                /* field by field: register, lowest bit, width, value for a 25 and a 40 MHz crystal */
{
	static const struct { u16 r; u8 at, w; u32 v25, v40; } t[] = {
		{ 0x400, 8, 1, 1, 1 }, { 0x400, 9, 2, 0, 0 }, { 0, 4, 1, 1, 1 }, { 0, 5, 1, 0, 0 }, { 0x4ac, 16, 3, 3, 3 },     /* crystal type by hand, port off, loop resistor */
		{ 0x4bc, 24, 8, 0x64, 0x7d }, { 0x490, 12, 4, 10, 8 }, { 0x490, 6, 2, 0, 1 }, { 0x4c0, 0, 32, 0x19000000, 0x1f400000 },        /* PLL */
		{ 0x4a4, 0, 16, 0x18d, 0x13d }, { 0x4a8, 16, 16, 0x4a, 0x74 }, { 0x4a8, 0, 16, 0x4a, 0x74 },            /* spread spectrum period and depth */
		{ 0x498, 0, 8, 5, 5 }, { 0, 5, 1, 1, 1 }, { 0, 4, 1, 0, 0 } };                                          /* output driver, port on */
	int fast = sr(0x10) >> 6 & 1;
	for (u32 i = 0; i < sizeof t / sizeof *t; i++) { u32 m = (t[i].w == 32 ? ~0u : BIT(t[i].w) - 1) << t[i].at; srmw(PPHY + t[i].r, m, (fast ? t[i].v40 : t[i].v25) << t[i].at); }
}
static void perst(int high) { sw(high ? 0x634 : 0x644, BIT(4)); srmw(0x604, 0, BIT(4)); srmw(GPIOMODE, 0, PERST_GPIO); }
static int to_loader(void)              /* the reset pin does not stop the chip's processor: its firmware outlives a restart of ours, and then no new one can be loaded */
{
	rmw(GLO_CFG, BIT(9), 5); running = 1; dead = misses = 0; if (left < 50000) left = 50000;        /* past the send scheduler no command is fetched */
	int r = hw5_mcu(0xef, 0, 0, 1), k = until(CONN_MISC, FW_RDY, 0, 1000); running = dead = misses = 0;
	logf_("wifi5: chip %s its loader (%d, %lx)", k ? "is back in" : "does not go back to", r, X(rr(CONN_MISC))); if (k) board_chip5(0); return k ? 0 : -1;
}
void hw5_off(void)
{
	if (mapped && running && (rr(HW_CHIPID) & 0xffff) == 0x7663) to_loader();
	if (mapped) { rmw(GLO_CFG, 5, 0); for (int i = 0; i < 100 && rr(GLO_CFG) & 10; i++) board_udelay(100); }        /* no DMA into memory that is about to be reused */
	mapped = running = 0;
	perst(0); board_udelay(1000);
	if (sr(CLKCFG1) & PCIE && !(sr(RSTCTL) & PCIE)) srmw(PPHY, BIT(5), BIT(4));
	srmw(RSTCTL, 0, PCIE); srmw(CLKCFG1, PCIE, 0);
}
static int link_try(int gpio)
{
	u32 ms = 1000;
	perst(0); srmw(RSTCTL, 0, PCIE); nap(10);
	srmw(CLKCFG1, 0, PCIE); if (!gpio) srmw(GPIOMODE, PERST_GPIO, 0);
	srmw(RSTCTL, PCIE, 0); nap(100);
	phy_up(); cfg_w(0, 0x70c, (cfg_r(0, 0x70c) & 0xffff0000u) | 0x5000);             /* training sequences to leave power saving */
	srmw(RC, 0, BIT(1)); nap(100); srmw(RC, BIT(1), 0); if (gpio) perst(1);         /* reset must stay on for 100 ms after the clock is there */
	for (; ms && !(sr(PORT + 0x50) & 1); ms--) nap(1);
	logf_("wifi5: PCIe link %s after %lu ms (reset by %s)", ms ? "up" : "down", X(1000 - ms), gpio ? "GPIO" : "port");
	return ms ? 0 : -1;
}
static int link_up5(void)
{
	u32 id = 0, sz;
	if (link_try(0)) { dump_rc(); if (link_try(1)) { dump_rc(); return HW5_LINK; } }
	nap(150);               /* the link is up long before the chip can answer, and a read that nobody answers stops our processor for good: only the watchdog ends that */
	if (!(sr(PORT + 0x50) & 1)) { logf_("wifi5: PCIe link lost again"); dump_rc(); return HW5_LINK; }
	sw(RC + 0x28, ~0u); sw(RC + 0x2c, 0x10160000); sw(PORT + 0x10, 0x7fff0001); sw(PORT + 0x18, 0); sw(PORT + 0x34, 0x06040001);  /* the chip sees our memory at 0 */
	cfg_w(0, 0x10, 0); cfg_w(0, 0x18, 0x00010100); cfg_w(0, 0x20, 0x20002000); cfg_w(0, 0x24, 0x0000fff0); cfg_w(0, 4, cfg_r(0, 4) | 7);  /* bus 1 behind the bridge, 1 MB at 0x20000000 */
	for (int i = 0; i < 100 && (id = cfg_r(1, 0)) != 0x766314c3; i++) nap(10);
	if (id != 0x766314c3) { logf_("wifi5: PCIe device is %lx", X(id)); dump_rc(); return HW5_CHIP; }
	logf_("wifi5: PCIe device answers");
	cfg_w(1, 0x10, ~0u); sz = cfg_r(1, 0x10); cfg_w(1, 0x10, 0x20000000); cfg_w(1, 0x14, 0);
	cfg_w(1, 4, (cfg_r(1, 4) & 0xffff) | 0x406);    /* memory, bus master, no interrupt line */
	if (map_window()) { logf_("wifi5: this processor has no TLB"); return HW5_CHIP; }
	mapped = 1; id = rr(HW_CHIPID);
	logf_("wifi5: chip %lx rev %lx, window %lx, link %lx", X(id), X(rr(HW_REV)), X(sz), X(cfg_r(1, 0x80)));
	if ((id & 0xffff) != 0x7663) { dump_rc(); return HW5_CHIP; }
	return 0;
}

/* ---- DMA rings ---- */
#define DONE BIT(31)
#define LAST BIT(30)
#define RXB 2048
#define NRX 64
#define NRX1 32
#define MAXF 3                          /* a packet is at most this many buffers */
#define TXB 1728                        /* 32 TXD + 32 pointer block + frame */
#define TXROOM (TXB - 64)
#define CMDB 2048
#define FWB 4096
#define HDR sizeof(u32[16])
struct desc { volatile u32 buf0, ctrl, buf1, info; };
struct ring { u16 reg, n, i, dma, sz; struct desc *d; u8 *b; };
enum { DATA, MGMT, CMD, FWDL, BK, VI, VO, NTX };
static struct desc dd[HW5_NTOK] __attribute__((aligned(32))), dm[32] __attribute__((aligned(32))), dc[4] __attribute__((aligned(32))), df[8] __attribute__((aligned(32))), da[HW5_NTOK] __attribute__((aligned(32))), db[HW5_NTOK] __attribute__((aligned(32))), dv[HW5_NTOK] __attribute__((aligned(32))), dr[NRX + NRX1] __attribute__((aligned(32)));
static u8 tb[HW5_NTOK][TXB] __attribute__((aligned(32))), cb[4][CMDB] __attribute__((aligned(32)));
static u8 rb[NRX + MAXF - 1][RXB] __attribute__((aligned(32))), rb1[NRX1 + MAXF - 1][RXB] __attribute__((aligned(32)));      /* the extra ones: room to straighten a packet that wraps around the end */
/* hardware rings: 0 background, 1 best effort, 2 video, 4 voice (3 has no credit), 5 management, 15 commands, 3 firmware (its buffers borrow the frame buffers, unused by then). Every class needs its own: the chip's DMA scheduler takes a page from the credit of
 * the ring's class and gives it back to that of the frame. All in ring 1, each frame of another class cost one for good, and after some 2000 the ring stood still */
static struct ring tx[NTX] = { { TX_RING(1), HW5_NTOK, 0, 0, 0, dd, 0 }, { TX_RING(5), 32, 0, 0, 0, dm, 0 }, { TX_RING(15), 4, 0, 0, CMDB, dc, cb[0] }, { TX_RING(3), 8, 0, 0, FWB, df, tb[0] }, { TX_RING(0), HW5_NTOK, 0, 0, 0, db, 0 }, { TX_RING(2), HW5_NTOK, 0, 0, 0, dv, 0 }, { TX_RING(4), HW5_NTOK, 0, 0, 0, da, 0 } };
static struct ring rx[2] = { { RX_RING(0), NRX, 0, 0, RXB, dr, rb[0] }, { RX_RING(1), NRX1, 0, 0, RXB, dr + NRX, rb1[0] } };
static u8 eaten[2][NRX], used[HW5_NTOK], freeq[HW5_NTOK], fh, inside; static int nfree;
static u32 n_tx[2], n_full, n_rx[2], n_lost, n_stale, n_freed;
_Static_assert(8 * FWB <= sizeof tb && NRX1 <= NRX && TXB % 32 == 0, "buffers");

static void ring_set(struct ring *q)
{
	struct desc *d = UNC(q->d);
	for (u32 i = 0; i < q->n; i++) d[i].ctrl = DONE;
	q->i = q->dma = 0; wr(q->reg + 8, 0); wr(q->reg + 12, 0); wr(q->reg, PHYS(q->d)); wr(q->reg + 4, q->n);
}
static int dma_up(void)
{
	board_flush(); memset(eaten, 0, sizeof eaten); memset(used, 0, sizeof used); inside = 0;
	for (int i = 0; i < HW5_NTOK; i++) freeq[i] = i;
	nfree = HW5_NTOK; fh = 0;
	wr(GLO_CFG, BIT(6) | BIT(12) | BIT(28));                        /* TX write back, little endian, no TX info */
	rmw(GLO_CFG, 3u << 22 | 3u << 10 | 3u << 4, BIT(9) | BIT(22) | 3u << 10 | 3u << 4);   /* burst sizes, several DMA engines */
	wr(RST_IDX, ~0u);
	for (int i = NTX - 1; i >= 0; i--) ring_set(&tx[i]);
	for (int k = 1; k >= 0; k--) {
		struct ring *q = &rx[k]; struct desc *d = UNC(q->d); ring_set(q);
		for (u32 i = 0; i < q->n; i++) { d[i].buf0 = PHYS(q->b + i * RXB); d[i].buf1 = d[i].info = 0; d[i].ctrl = RXB << 16; }
		SYNC(); wr(q->reg + 8, q->n - 1);       /* one stays free: full would look like empty */
	}
	wr(DELAY_INT, 0);
	if (!until(GLO_CFG, 10, 0, 10)) { logf_("wifi5: DMA does not become idle"); return HW5_DMA; }
	rmw(GLO_CFG, 0, BIT(0) | BIT(2) | BIT(6));
	/* page quotas between the DMA and the send queues */
	rmw(SHDL(0x1c), 0x0fff0fff, 1 | 8 << 16); wr(SHDL(0x10), 0xffc80000); wr(SHDL(0x08), 0x70068037);
	for (int i = 0; i < 5; i++) wr(SHDL(0x20 + i * 4), 0x40 | 0x800 << 16);
	wr(SHDL(0x34), 0x40 | 0x40 << 16); wr(SHDL(0x5c), 0x20 | 0x20 << 16);
	wr(SHDL(0xd0), 0x42104210); wr(SHDL(0xd4), 0x42104210); wr(SHDL(0xd8), 0x00050005); wr(SHDL(0xdc), 0);
	wr(SHDL(0xb0), 0x6012345f); wr(SHDL(0xb4), 0xedcba987);
	wr(MCU2HOST_ENABLE, 0x3c);
	return 0;
}
static int ring_full(struct ring *q)    /* the chip's position is only asked for when ours has caught up: a read across PCIe is slow */
{
	u32 nx = (q->i + 1u) % q->n;
	if (nx != q->dma) return 0;
	u32 v = rr(q->reg + 12); if (v < q->n) q->dma = v;
	return nx == q->dma;
}
static void kick(struct ring *q, const u8 *b, u32 n)
{
	struct desc *d = (struct desc *)UNC(q->d) + q->i;
	d->buf0 = PHYS(b); d->buf1 = 0; d->info = 0; d->ctrl = n << 16 | LAST;
	q->i = (q->i + 1u) % q->n; SYNC(); wr(q->reg + 8, q->i);
}
int hw5_room(void) { int n = nfree - 8; return running && n > 0 ? n : 0; }     /* the last ones are for management */
int hw5_tx(int r, const u8 *txd, u32 tn, const u8 *f, u32 n, int *token)
{
	static const u8 of[4] = { BK, DATA, VI, VO }; struct ring *q = &tx[r ? MGMT : of[txd[3] >> 2 & 3]]; u32 t; u8 *b;         /* class: the low bits of the queue number in the descriptor */
	if (!running || tn != 32 || txd[7] & 3 || !n || n > TXROOM) return HW5_ARG;
	if (nfree <= (r ? 0 : 8) || ring_full(q)) { n_full++; return HW5_FULL; }
	t = freeq[fh]; fh = (fh + 1) % HW5_NTOK; nfree--; used[t] = 1;
	b = UNC(tb[t]); cp(b, txd, 32); cp(b + 64, f, n);
	u32 *w = (void *)(b + 32);      /* struct mt76_connac_hw_txp */
	w[0] = t | BIT(15); w[1] = 0; w[2] = PHYS(b + 64); w[3] = n | BIT(15); w[4] = w[5] = w[6] = w[7] = 0;
	kick(q, b, 64); n_tx[!!r]++; if (token) *token = t;
	return 0;
}
static void tx_free(const u8 *b, u32 n)
{
	const u32 *w = (const void *)b; u32 k = w[0] >> 16 & 127;
	for (u32 i = 0; i < k && 8 + i * 4 + 4 <= n; i++) {
		u32 t = w[2 + i] & 0x7fff; if (t >= HW5_NTOK || !used[t]) continue;
		used[t] = 0; freeq[(fh + nfree) % HW5_NTOK] = t; nfree++; n_freed++;
	}
}

/* ---- receive ---- */
enum { P_FREE = 6, P_EVENT = 7 };
static struct desc *rxd(struct ring *q, u32 i) { return (struct desc *)UNC(q->d) + i; }
static int frags(struct ring *q, u32 at)        /* buffers of the packet that starts here, 0 = not all there yet */
{
	for (u32 k = 0; k < q->n - 1u; k++) { u32 c = rxd(q, (at + k) % q->n)->ctrl; if (!(c & DONE)) return 0; if (c & LAST) return k + 1; }
	return q->n - 1;                /* never ends: throw it all away */
}
static int is_event(const u8 *b, u32 n) { u32 w = *(const u32 *)(const void *)b; return n >= 28 && w >> 29 == P_EVENT && (w >> 16 & 15) != 1; }
static int unasked(const u8 *b)
{
	u8 e = b[20], x = b[24];        /* beacon lost, scheduled scan done, absence, scan done, core dump, remain on channel; temperature, log, crash, power save */
	return !b[21] || e == 0x13 || e == 0x23 || e == 0x11 || e == 0x0d || e == 0xf0 || e == 0x10 || x == 0x22 || x == 0x13 || x == 0x23 || x == 0x05;
}
static u32 len0(u32 c) { c = c >> 16 & 0x3fff; return c > RXB ? 0 : c; }
static void give_back(struct ring *q, u32 k)
{
	u32 last = q->i;
	while (k--) { last = q->i; eaten[q - rx][last] = 0; rxd(q, last)->info = 0; rxd(q, last)->ctrl = RXB << 16; q->i = (last + 1u) % q->n; }
	SYNC(); wr(q->reg + 8, last);
}
static u8 *whole(struct ring *q, u32 k, u32 *n)         /* packet at our position in one piece */
{
	u8 *b = UNC(q->b + q->i * RXB); *n = len0(rxd(q, q->i)->ctrl);
	for (u32 j = 1; j < k; j++) { u32 i = (q->i + j) % q->n, l = len0(rxd(q, i)->ctrl); u8 *s = UNC(q->b + i * RXB); if (s != b + *n) memmove(b + *n, s, l); *n += l; }
	return b;
}
void hw5_poll(void)
{
	if (!mapped || inside) return;
	inside = settled = 1;
	for (int r = 1; r >= 0; r--) for (int c = 0; c < 32 && mapped; c++) {
		struct ring *q = &rx[r]; u32 k = frags(q, q->i), n; u8 *b;
		if (!k) break;
		n_rx[r]++;
		if (k > MAXF) n_lost++;
		else if (!eaten[r][q->i]) {
			b = whole(q, k, &n);
			if (n >= 8 && *(u32 *)(void *)b >> 29 == P_FREE) tx_free(b, n);
			if (is_event(b, n) && unasked(b)) { static u32 at; static int k; if (now_ms() - at > 60000) at = now_ms(), k = 0; if (b[20] != 0xf0 && k++ < 6) logf_("wifi5: chip event %x %x", b[20], b[24]); }
			if (is_event(b, n) && !unasked(b)) n_stale++; else if (n >= 4) mac5_rx(b, n);
		}
		if (mapped) give_back(q, k);
	}
	inside = 0;
}

/* ---- commands ---- */
#define C_QUERY BIT(16)
#define C_UNI BIT(17)
#define C_CE BIT(18)
#define EXT(c) (0xed | (c) << 8)
#define SCATTER 0xee
static u8 rep[512]; static u32 rep_n;
static u8 *cmd_buf(struct ring *q)
{
	for (int t = 0; ring_full(q); t++) { if (t == 10000) return 0; board_udelay(100); }
	return UNC(q->b + q->i * q->sz);
}
static u32 cmd_hdr(int c) { return c & C_UNI ? 48 : 64; }
static int cmd_go(struct ring *q, u8 *b, int c, u32 n)          /* what mt7615_mcu_fill_msg builds; n bytes already follow the header */
{
	u32 h = cmd_hdr(c), id = c & 255, ext = c >> 8 & 255, fw = c == SCATTER, w[16] = { 0 };
	seq = (seq + 1) & 15; if (!seq) seq = 1;
	w[0] = (n + h) | BIT(31) | (fw ? 0x1e : 0) << 26; w[1] = BIT(15) | 1 << 13 | (fw ? 3 : 2) << 24;
	if (c & C_UNI) { w[8] = (n + h - 32) | id << 16; w[9] = 0xa0 << 8 | (u32)seq << 24; w[10] = 7u << 24; }
	else {
		u32 set = ext || c & C_CE ? !(c & C_QUERY) : 3;
		w[8] = (n + h - 32) | (BIT(15) | (fw ? 0x1e : 0) << 10) << 16; w[9] = id | 0xa0 << 8 | set << 16 | (u32)seq << 24; w[10] = ext << 8 | (ext ? 1u << 24 : 0);
	}
	cp(b, (u8 *)w, h); kick(q, b, n + h);
	return seq;
}
static void make_room(struct ring *q)   /* a ring full of frames nobody may take now would keep the reply out. Notices of sent frames still count, in both halves: the upper one only does its sums with them */
{
	u32 k;
	if (inside) return;             /* the frame being handled is the oldest: nothing can go before it */
	for (u32 i = 0; i < q->n - 1u; i++) if (!(rxd(q, (q->i + i) % q->n)->ctrl & DONE)) return;
	for (int i = 0; i < 4 && (k = frags(q, q->i)); i++) { u32 n; u8 *b = whole(q, k > MAXF ? 1 : k, &n); if (n >= 8 && *(u32 *)(void *)b >> 29 == P_FREE) { tx_free(b, n); mac5_rx(b, n); } else { last_words(b, n); n_lost++; } give_back(q, k); }
}
static void waiting(void)               /* what lies in the receive rings, unread */
{
	for (int r = 0; r < 2; r++) { struct ring *q = &rx[r]; u32 at = q->i; if (!q->n || !q->d) continue; for (u32 k, g = 0; g < q->n - 1u && (k = frags(q, at)); at = (at + k) % q->n, g += k) if (k == 1) last_words(UNC(q->b + at * RXB), len0(rxd(q, at)->ctrl)); }
}
static int reply(int c, int want, u32 ms)
{
	for (ms *= 10;; ms--) {
		for (int r = 1; r >= 0; r--) {
			struct ring *q = &rx[r]; u32 at = q->i;
			for (u32 k, gone = 0; gone < q->n - 1u && (k = frags(q, at)); at = (at + k) % q->n, gone += k) {
				u8 *b = UNC(q->b + at * RXB); u32 n = len0(rxd(q, at)->ctrl);
				if (k > 1 || eaten[r][at] || !is_event(b, n) || b[21] != want || (unasked(b) && !((c & 255) == 0xed && b[24] == (c >> 8 & 255)))) continue;
				eaten[r][at] = 1; misses = 0; rep_n = n - 28 < sizeof rep ? n - 28 : sizeof rep; memcpy(rep, b + 28, rep_n);
				if (c == 0x10) return b[24];                    /* patch semaphore */
				if (c & C_UNI) { u32 v = rep_n >= 8 ? *(u32 *)(void *)(rep + 4) : 0; return v ? (v & 0x7fffffff) | (v >> 31) : 0; }
				return 0;
			}
			make_room(q);
		}
		if (!ms) break;
		board_udelay(100);
	}
	logf_("wifi5: no answer to command %x (number %d)", c, want); dump();
	if (++misses > 1) dead = 1;     /* every further wait would only bring the watchdog closer */
	return HW5_TIMEOUT;
}
/* How long an answer may take, in ms. Nothing else runs meanwhile, 2.4 GHz included: in normal use not long, and even less patience after a miss. Setting a channel includes measurements by the chip */
static u32 patience(int c) { return misses || (settled && c != EXT(8) && c != EXT(0x4e) && c != EXT(0x21)) ? 500 : 3000; }
int hw5_mcu(int c, const void *p, u32 n, int wait)
{
	struct ring *q = &tx[running ? CMD : FWDL]; u32 h = cmd_hdr(c); u8 *b;
	if (!mapped || n > CMDB - HDR) return HW5_ARG;
	if (dead) return HW5_TIMEOUT;
	if (!(b = cmd_buf(q))) { logf_("wifi5: command ring does not move"); dump(); dead = 1; return HW5_TIMEOUT; }
	cp(b + h, p, n); n = cmd_go(q, b, c, n);
	return wait ? reply(c, n, patience(c)) : 0;
}
const u8 *hw5_reply(u32 *n) { *n = rep_n; return rep; }

/* ---- firmware ---- */
struct pack { u32 magic, kind, size[2], crc[2], rsv, check; } __attribute__((aligned(4)));      /* os/fw5.py: this, ROM patch, main firmware */
static u32 crc_on(u32 c, const u8 *p, u32 n) { while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = c >> 1 ^ (0xedb88320 & -(c & 1)); } return c; }
static int fw_send(u32 off, u32 n, u32 addr, u32 mode, u32 *crc)         /* straight from flash into the DMA buffers */
{
	u32 a[3] = { addr, n, mode }; int r = hw5_mcu(1, a, sizeof a, 1);
	if (r) { logf_("wifi5: download to %lx refused (%d)", X(addr), r); return -1; }
	for (u32 k; n; n -= k, off += k) {
		u8 *b = cmd_buf(&tx[FWDL]); k = n < FWB - HDR ? n : FWB - HDR;
		if (!b || board_fw5(off, b + HDR, k)) { logf_("wifi5: %s at %lu", b ? "cannot read the firmware" : "download stopped moving", X(off)); if (!b) dump(); return -1; }
		*crc = crc_on(*crc, b + HDR, k); cmd_go(&tx[FWDL], b, SCATTER, k);
	}
	return 0;
}
static int fw_patch(const struct pack *p)
{
	struct { char date[16], plat[4]; u8 ver[4], pver[4], sum[2]; } __attribute__((packed)) h; u32 one = 1, zero = 0, crc; int s, r = -1;
	if (board_fw5(sizeof *p, &h, sizeof h)) return -1;
	crc = crc_on(~0u, (u8 *)&h, sizeof h);
	logf_("wifi5: patch %.15s for %.4s, %lu bytes", h.date, h.plat, X(p->size[0]));
	s = hw5_mcu(0x10, &one, 4, 1);
	if (s == 1) { logf_("wifi5: patch already there"); return 0; }
	if (s != 2) { logf_("wifi5: patch semaphore says %d", s); return -1; }
	if (!fw_send(sizeof *p + sizeof h, p->size[0] - sizeof h, 0xdc000, BIT(31), &crc)) {
		if (~crc != p->crc[0]) logf_("wifi5: patch is damaged in flash"); else if ((r = hw5_mcu(7, &zero, 4, 1))) logf_("wifi5: patch did not start (%d)", r);
	}
	s = hw5_mcu(0x10, &zero, 4, 1); if (s != 3) { logf_("wifi5: patch semaphore stays (%d)", s); r = -1; }
	return r;
}
static int fw_ram(const struct pack *p)
{
	u32 base = sizeof *p + p->size[0], n = p->size[1], off = 0, crc = ~0u, st[2] = { 2, 0 }; int r; u8 t[36], b[64];       /* option: calibrate later, when a channel is set */
	if (board_fw5(base + n - 36, t, 36)) return -1;
	logf_("wifi5: firmware %.10s of %.14s, %d parts, %lu bytes", t + 7, t + 17, t[2], X(n));
	for (int i = 0; i < t[2]; i++) {
		struct { u32 crc, dsize, blk, rsv, addr, len; u8 set, x[15]; } g; u32 e = (t[2] - i) * 40u + 36;
		if (e > n || board_fw5(base + n - e, &g, 40)) return -1;
		if (g.len > n - e || off > n - e - g.len) { logf_("wifi5: firmware part %d is too long", i); return -1; }
		if (fw_send(base + off, g.len, g.addr, (g.set & 1 ? 9 : 0) | (g.set & 6) | BIT(31), &crc)) return -1;
		off += g.len; if (g.set & BIT(5)) { st[1] = g.addr; st[0] |= 1; }
	}
	for (u32 k; off < n; off += k) { k = n - off < sizeof b ? n - off : sizeof b; if (board_fw5(base + off, b, k)) return -1; crc = crc_on(crc, b, k); }
	if (~crc != p->crc[1]) { logf_("wifi5: firmware is damaged in flash"); return -1; }
	logf_("wifi5: start at %lx, option %lu", X(st[1]), X(st[0]));
	if ((r = hw5_mcu(2, st, sizeof st, 1))) logf_("wifi5: firmware did not start (%d)", r);
	return r;
}

/* ---- calibration ---- */
static u8 ee[4 + 0x600] __attribute__((aligned(4)));    /* in front: the header of the command that carries it */
const u8 *hw5_eeprom(void) { return ee + 4; }
static int efuse(u8 *d)
{
	if (rr(EFUSE) & BIT(30)) return -1;             /* nothing burnt */
	for (u32 a = 0; a < 0x600; a += 16) {
		wr(EFUSE + 8, (rr(EFUSE + 8) & ~(0x3ffu << 16 | 3u << 6)) | (a & 0x3ff) << 16 | BIT(30));     /* the address has 10 bits, so the last third repeats the first bytes, as under Linux */
		if (!until(EFUSE + 8, BIT(30), 0, 1)) return -1;
		board_udelay(2); u32 v = rr(EFUSE + 8); int none = (v & 0x3f) == 0x3f || !(v & BIT(29));
		for (int i = 0; i < 4; i++) { v = none ? 0 : rr(EFUSE + 0x30 + i * 4); memcpy(d + a + i * 4, &v, 4); }
	}
	return 0;
}
static int cal_load(const u8 *cal)
{
	u8 *d = ee + 4; int own = cal && cal[0] == 0x63 && cal[1] == 0x76;
	if (own) memcpy(d, cal, 0x600); else if (efuse(d) || d[0] != 0x63 || d[1] != 0x76) { logf_("wifi5: no calibration, neither in flash nor in the chip"); return -1; }
	logf_("wifi5: calibration from %s, version %02x%02x", own ? "flash" : "the chip", d[3], d[2]);
	ee[0] = ee[1] = 1; ee[2] = 0; ee[3] = 6;        /* from the host, whole image, 0x600 bytes */
	return 0;
}

static int bring_up(const u8 *cal)
{
	struct pack p; int r; u32 quiet = 0;
	if (board_fw5(0, &p, sizeof p) || p.magic != 0x36363735 || ~crc_on(~0u, (u8 *)&p, sizeof p - 4) != p.check || p.size[0] < 64 || p.size[1] < 128) { logf_("wifi5: no firmware in this image"); return HW5_NOFW; }
	hw5_fw = p.kind;
	/* Seen on the unit: no reset we have stops the chip's processor. Its firmware, left alone by a restart of ours, falls asleep, and the first read from its memory then never ends */
	if (board_chip5(-1)) { logf_("wifi5: the chip still runs what an earlier start gave it, only a power cut ends that"); return HW5_STALE; }
	if ((r = link_up5())) return r;
	if (hw5_level < 2) { logf_("wifi5: stopping after the link, as asked"); return HW5_STOPPED; }
	wr(INT_MASK, 0); wr(IRQ_ENABLE, 1); wr(INT_SOURCE, ~0u);
	if (cal_load(cal)) return HW5_CAL;
	rmw(IRQ_SEL4, BIT(1), 0); rmw(IRQ_SEL4, 0, BIT(1));             /* its reset unit */
	if ((r = dma_up())) { dump(); return r; }
	logf_("wifi5: DMA runs (%lx)", X(rr(GLO_CFG)));
	wr(DOORBELL, 2); until(CONN_MISC, 1, 0, 3); wr(LPCTL, 2);       /* the registers are ours, not the firmware's */
	if (!until(LPCTL, 1, 0, 3000)) { logf_("wifi5: chip does not hand over control"); dump(); return HW5_OWN; }
	if (rr(CONN_MISC) & FW_RDY) {           /* survived the reset: ask it to go back to the loader */
		logf_("wifi5: old firmware still runs"); if (to_loader()) { dump(); return HW5_START; }
	}
	rmw(GLO_CFG, 0, BIT(9));                                        /* the download goes past the send scheduler */
	if (fw_patch(&p)) { dump(); return HW5_PATCH; }
	board_chip5(1);
	if (fw_ram(&p)) { dump(); return HW5_RAM; }
	if (!until(CONN_MISC, FW_RDY, FW_RDY, 1500)) { logf_("wifi5: firmware does not report ready"); dump(); return HW5_START; }
	rmw(GLO_CFG, BIT(9), 0); running = 1;
	if ((r = hw5_mcu(EXT(0x13), &quiet, 4, 1))) { logf_("wifi5: firmware does not listen (%d)", r); return HW5_START; }
	logf_("wifi5: firmware runs, %lu ms of waiting left over", X(left / 10));
	if (hw5_level < 3) { logf_("wifi5: stopping after the firmware start, as asked"); return HW5_STOPPED; }
	if ((r = hw5_mcu(EXT(0x21), ee, sizeof ee, 1))) { logf_("wifi5: calibration refused (%d)", r); return HW5_CAL; }
	return 0;
}
static u32 still[NTX], fat;                  /* since when a sending ring stands still, no sent frame comes back */
int hw5_init(const u8 *cal)
{
	memset(still, 0, sizeof still); fat = 0; told = 0;
	int r; hw5_off(); left = 150000; dead = misses = seq = settled = 0;
	r = bring_up(cal);
	if (r < 0) { hw5_off(); logf_("wifi5: gave up (%d), chip is back in reset", r); }
	return r;
}

/* what the chip holds: places not in use, its free pages, and every queue with frames in it as set.class.place=frames. Registers as in Linux' mt7615/debugfs.c */
void hw5_queues(void)
{
	char t[200] = ""; u32 k = 0; if (!running || dead) return;
	for (u32 i = 0; i < 16; i++) {
		u32 set = i & 3, ac = i >> 2, e; if (set == 3) continue;
		e = rr(0x8300 + 16 * ac + 4 * set);
		for (u32 j = 0; j < 32 && k < sizeof t - 24; j++) if (!(e >> j & 1)) { wr(0x81b0, BIT(31) | BIT(15) | ac << 8 | set << 5 | j); k += (u32)snprintf(t + k, sizeof t - k, " %lu.%lu.%lu=%lu", X(set), X(ac), X(j), X(rr(0x81bc) & 0xfff)); }
	}
	static const u16 z[] = { 0x1000, 0x1100, 0x1200, 0x4000, 0x4100, 0x4200, 0x4300 };      /* outside the clients' queues: management, held broadcasts, beacons; the firmware's own four */
	for (u32 i = 0; i < 7 && k < sizeof t - 24; i++) { u32 c = BIT(31) | (z[i] & 0x4000 ? z[i] : BIT(15) | z[i]), v; wr(0x81b0, c); if ((v = rr(0x81bc) & 0xfff)) k += (u32)snprintf(t + k, sizeof t - k, " q%x=%lu", z[i], X(v)); }
	logf_("wifi5: %d places free, empty %lx, pages %lx %lx %lx, waiting:%s", nfree, X(rr(0x80b0)), X(rr(PSE_PG_INFO)), X(rr(0xc100)), X(rr(0x8100)), k ? t : " none");
	logf_("wifi5: credits by group, status %lx %lx: %lx %lx %lx %lx %lx %lx, 15: %lx; ring 1 %lu behind", X(rr(SHDL(0x100))), X(rr(SHDL(0x104))), X(rr(SHDL(0x140))), X(rr(SHDL(0x144))), X(rr(SHDL(0x148))), X(rr(SHDL(0x14c))), X(rr(SHDL(0x150))), X(rr(SHDL(0x154))), X(rr(SHDL(0x17c))), X((tx[DATA].i + tx[DATA].n - rr(tx[DATA].reg + 12)) % tx[DATA].n));
}
void hw5_counts(void) { logf_("wifi5: %lu data, %lu management sent, %lu finished, %lu had no room, %lu + %lu received, %lu lost, %lu late answers", X(n_tx[0]), X(n_tx[1]), X(n_freed), X(n_full), X(n_rx[0]), X(n_rx[1]), X(n_lost), X(n_stale)); }
int hw5_stuck(int held)
{
	static u16 pos[NTX]; static u32 fwas; u32 now = now_ms() | 1, s;
	if (!running) return 0;
	if (dead) return 1;
	if ((rr(HW_CHIPID) & 0xffff) != 0x7663) { logf_("wifi5: chip does not answer any more"); mapped = running = 0; return 1; }
	if ((s = rr(MCU2HOST_STATUS) & 0x3c)) { wr(MCU2HOST_STATUS, s); if (s & 4) { logf_("wifi5: the chip reports an error (%lx)", X(s)); dump(); return 1; } }
	for (int i = 0; i < NTX; i++) {
		struct ring *q = &tx[i]; u32 d = rr(q->reg + 12);
		if (d == q->i || d != pos[i] || !still[i]) { pos[i] = d; still[i] = now; continue; }
		if (!i && now - still[i] < 1900) { logf_("wifi5: sending ring stands still"); hw5_queues(); }
		if (now - still[i] > 3000) { logf_("wifi5: sending ring %x is stuck at %lu of %d", q->reg, X(d), q->i); dump(); still[i] = 0; return 1; }
	}
	if (nfree > 8 || HW5_NTOK - nfree - held < 24 || n_freed != fwas || !fat) { fat = now; fwas = n_freed; }
	else if (now - fat > 5000) { logf_("wifi5: no sent frame comes back"); dump(); fat = 0; return 1; }
	return 0;
}
