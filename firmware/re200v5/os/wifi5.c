/* SPDX-License-Identifier: ISC */
/* 5 GHz radio, the part above the PCIe transport: commands to the offload firmware (version 3), frame descriptors, client table.
 * After Linux's mt7615 and mt76_connac drivers (Copyright (C) MediaTek Inc., Roy Luo, Ryder Lee, Felix Fietkau, Lorenzo Bianconi, ISC).
 * tests/wifi5test.c compares what is sent here with what those drivers send. */
#include "wifi5.h"
#include "net.h"
#include <stdio.h>
#include <string.h>
#if __has_include("wifi5_hw.h")
#include "wifi5_hw.h"
#elif __has_include("hw5_hw.h")
#include "hw5_hw.h"
#else                                   /* the PCIe half */
extern int hw5_fw;
int hw5_init(const uint8_t *cal); const uint8_t *hw5_eeprom(void);
uint32_t hw5_rr(uint32_t addr); void hw5_wr(uint32_t addr, uint32_t val);
int hw5_mcu(int cmd, const void *p, uint32_t n, int wait);
int hw5_tx(int ring, const uint8_t *txd, uint32_t tn, const uint8_t *frame, uint32_t n, int *token);
void hw5_poll(void);
int hw5_stuck(int held); void hw5_queues(void); void hw5_off(void);
#endif
void mac5_rx(const uint8_t *b, uint32_t n);
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define BIT(n) (1u << (n))
#define F(v, hi, lo) ((u32)(v) >> (lo) & (~0u >> (31 - (hi) + (lo))))   /* bits hi..lo of v */
#define rr hw5_rr
#define wr hw5_wr
static void rmw(u32 a, u32 clr, u32 set) { wr(a, (rr(a) & ~clr) | set); }
static void set(u32 a, u32 v) { rmw(a, 0, v); }
void board_udelay(uint32_t us);

/* registers (mt7615/regs.h with the mt7663e map) */
#define ARB_SCR 0x20c80
#define AGG 0x22000
#define TMAC 0x24000
#define RFCR 0x25000                    /* receive filter: 1 = drop */
#define MIB_TIME0 0x253c4
#define MIB_AIRTIME0 0x25380
#define DMA_DCR0 0x27000
#define DMA_RCFR0 0x27070
#define PFCR 0x28000
#define RICR0 0x29010
#define RIUCR0 0x29020
#define WTBL_UPDATE 0x29830
#define   WU_RXINFO BIT(11)
#define   WU_ADM_CLEAR BIT(12)
#define   WU_RATE BIT(13)
#define   WU_TX_CLEAR BIT(14)
#define   WU_BUSY BIT(31)
#define MIB_SCR0 0x2d000
#define MIB_BUSY 0x2d02c
#define WT(w) (0x30000 + (w) * 256)
#define PHY 0x82070000

/* commands, numbered as mt76_connac_mcu.h does */
#define EXT(n) (0xed | (n) << 8)
#define UNI(n) (BIT(17) | (n))
#define CE(n) (BIT(18) | (n))
#define DEV_INFO UNI(1)
#define BSS_INFO UNI(2)
#define STA_REC UNI(3)

#define NW 32                           /* table entries of this chip: 0 management, 1..25 clients, 31-b broadcasts of network b */
#define UP 3    /* the uplink's number in the firmware, which knows 0..3: with number 4 it took the interface and died when that got connected (seen on the unit). So three networks of our own */
#define UP_API 4                        /* what the rest of the program calls it */
#define NR(b) ((b) == UP_API ? UP : (b))
#define ROW(w) ((w) == 31 - UP_API ? 31 - UP : (w))     /* and its line for broadcasts */
static const u8 *ee;
static u8 mac[UP + 1][6], above[6], cur[4] = { 36, 36, 0, 0 };          /* channel, centre, width 0..2 */
static struct { u8 mac[6], bss, on, ps, out, ht, rate; int8_t rssi; } cl[NW];         /* out: frames the radio still holds; entries above 26 only use that. ht, rate, rssi: of the last frame received, 0 = none yet */
static u32 moved[NW];                   /* when the last of these frames was finished, or the first one went out */
static u8 owner[128];                   /* whose frame carries this token */
u32 wifi5_frames;
static u32 hash[UP], bat, btu, n_tx[3], n_full, n_rx, n_lost, n_bcn, n_bad, n_novec, fails;
static int nap, upif, away, partial, up, cap2 = 255, sent2 = -1;

/* Receiving. While a command waits for its answer frames keep coming, but the caller may be in the middle of handling one: they are
 * put aside here. So are the management frames that make the caller send commands, because an answer cannot arrive inside hw5_poll. */
static u8 later[12288] __attribute__((aligned(4))); static u32 ln;
static int busy, direct;                /* direct: called from inside hw5_poll */
struct held { u32 n; struct rxinfo r; };
static u8 am[3904] __attribute__((aligned(4))); static u32 amn, amh; static struct rxinfo amr;         /* an A-MSDU being put together */

/* ---- commands ---- */
static u8 mb[1168] __attribute__((aligned(4))); static u32 mn;
static void b1(u32 v) { mb[mn++] = v; }
static void b2(u32 v) { b1(v); b1(v >> 8); }
static void b4(u32 v) { b2(v); b2(v >> 16); }
static void bn(const void *p, u32 n) { memcpy(mb + mn, p, n); mn += n; }
static void bz(u32 n) { memset(mb + mn, 0, n); mn += n; }
static int mcu(int cmd, int wait)
{
	int r; busy++; r = hw5_mcu(cmd, mb, mn, wait && !direct); busy--;
	if (r) { n_bad++; fails++; logf_("wifi5: command %x (%lu bytes) failed", (unsigned)cmd, (unsigned long)mn); }
	else if (wait && !direct) fails = 0;
	mn = 0; return r;
}
static int omac(int b) { return b == UP ? 1 : b ? 16 + b : 0; }

static void wt_wait(void) { for (int i = 0; i < 500 && rr(WTBL_UPDATE) & WU_BUSY; i++) board_udelay(10); }
static void wt_update(int w, u32 m) { rmw(WTBL_UPDATE, 255, w | m); wt_wait(); }

static void dev_info(int b, int on) { b4(omac(b)); b2(0); b2(12); b1(on); b1(0); bn(mac[b], 6); mcu(DEV_INFO, 1); }
static void rlm(int b)          /* the channel, for the rates this network may use */
{
	b4(b); b2(2); b2(16); b1(cur[0]); b1(cur[1]); b1(0); b1(cur[2]); b1(2); b1(3); b1(1); b1(cur[2] ? 4 : 0);
	b1(cur[0] < cur[1] ? 1 : cur[0] > cur[1] ? 3 : 0); b1(1); b2(0); mcu(BSS_INFO, 1);
}
static void bss_basic(int b, int on, const u8 *id)      /* id 0: only the interface */
{
	b4(b); b2(0); b2(32); b1(on || (b == UP && id)); b1(omac(b)); b1(omac(b) > 16 ? 0 : omac(b)); b1(0); b4(b == UP ? 0x10001 : 0x10002);
	b1(id ? !on : 1); b1(b == UP); if (id) bn(id, 6); else bz(6);
	b2(31 - b); b2(id ? btu ? btu : 100 : 0); b1(!!id); b1(id ? 0x38 : 0); b2(31 - b); b2(id ? 0x38 : 0); b2(0);
	if (id) { b2(15); b2(8); b4(1); }
	mcu(BSS_INFO, 1); if (id) rlm(b);
}
static void sta_hdr(int b, int w, int n) { b1(b); b1(w); b2(n); b1(1); b1(omac(b)); b2(0); }
/* one entry of the client table and the firmware's record that belongs to it; m 0 = the broadcast entry */
static void sta_rec(int b, int w, const u8 *m, int on, int wmm, const u8 *ht, const u8 *vht)
{
	static const u8 bc[6] = { 255, 255, 255, 255, 255, 255 }; u32 at, hc = ht ? ht[0] | ht[1] << 8 : 0, vc = vht ? vht[0] | vht[1] << 8 | vht[2] << 16 | (u32)vht[3] << 24 : 0, own = b != UP;
	if (ht) hc &= cur[2] ? ~0x1010u : ~0x1052u;     /* only what both sides can do: no greenfield, no CCK, and 40 MHz only when we use it */
	vc &= ~(BIT(2) | BIT(3) | BIT(6) | 0x7ff800u);          /* no 160 MHz, no beamforming */
	sta_hdr(b, w, 1 + !!m + (m && on ? !!ht + !!vht + own : 0));
	if (m) {
		b2(0); b2(20); b4(own ? 0x10001 : 0x10002); b1(on ? 2 : 0); b1(wmm); b2(own ? w : 0); bn(m, 6); b2(on ? 3 : 1);
		if (on && ht) { b2(9); b2(8); b2(hc); b2(0); }
		if (on && vht) { b2(10); b2(12); b4(vc); bn(vht + 4, 2); bn(vht + 8, 2); }
		if (on && own) { b2(11); b2(12); bz(8); }       /* no automatic power save delivery */
	}
	at = mn; b2(13); b2(12); b1(w); b1(1); b2(0); b4(0);    /* 1 = clear the entry, then set */
	if (on) {
		b2(0); b2(20); bn(m ? m : bc, 6); b1(m ? omac(b) : 14); bz(2); b1(wmm); bz(2); b2(m && own ? w : 0); bz(2);
		b2(1); b2(12); b1(0); b1(!m || !own); b1(1); b1(1); b4(0);
		b2(16); b2(8); b4(24);          /* both antennas */
		b2(6); b2(8); b1(!own); b1(own); b1(1); b1(0);          /* leave received headers alone */
		if (m) {
			u32 k = 5;
			if (ht) { int e = vc >> 23 & 7, a = ht[2] & 3; b2(2); b2(12); b1(1); b1(hc & 1); b1(e > a ? e : a); b1(ht[2] >> 2 & 7); b4(0); k++; }
			if (vht) { b2(3); b2(12); b1(vc >> 4 & 1); b1(0); b1(1); bz(5); k++; }
			b2(13); b2(8); b1(ht && (hc >> 2 & 3) == 1); bz(3);     /* one antenna until asked, if the client wants that */
			if (ht) { b2(14); b2(16); b1(1); b1(5); b2(0); b4(~0xf00u); b4((hc & 0x60) << 3 | (vc & 0x20) << 5); k++; }     /* short guard intervals */
			mb[at + 6] = k;
		} else mb[at + 6] = 4;
		mb[at + 2] = mn - at;
	}
	mcu(STA_REC, 1);
}

/* ---- set-up ---- */
static int target2(int ch)              /* half dBm, both antennas together, as calibrated */
{
	int g = ch >= 184 ? 0 : ch <= 48 ? 1 : ch <= 64 ? 2 : ch <= 114 ? 4 : ch <= 144 ? 5 : ch <= 161 ? 6 : 7, a = ee[0x245 + g * 3], b = ee[0x2b5 + g * 3], d = ee[0x89];
	if (b > a) a = b;
	if (!a || a > 60) a = 28;       /* never written */
	a += 6; if ((d & 0xc0) == 0xc0) a += d & 63;
	return (a + 1) / 2 * 2;
}
int wifi5_dbm_max(int ch) { return ee ? target2(ch) / 2 : 0; }
static int power2(int ch) { int t = target2(ch); return t < cap2 ? t : cap2; }
static void domain(void)                /* the channels the firmware may use; which of them we do use is decided above */
{
	b4('0' | '0' << 8); b1(0); b1(3); b1(3); b1(0); b1(14); b1(28); b1(0); b1(0);
	for (int i = 1; i <= 14; i++) { b4(i); b4(0); }
	for (int i = 36; i <= 177; i += i == 64 ? 36 : i == 144 ? 5 : 4) { b4(i); b4(0); }
	mcu(CE(0x0f), 0);
}
static void rate_power(void)            /* the same limit for every rate, channel by channel */
{
	static const u8 span[][3] = { { 36, 64, 2 }, { 100, 128, 2 }, { 132, 144, 2 }, { 149, 161, 2 }, { 165, 165, 2 } }; u8 ch[45]; u32 n = 0;
	for (u32 i = 0; i < 5; i++) for (int c = span[i][0]; c <= span[i][1]; c += 2) ch[n++] = c;
	for (u32 i = 0; i < n; i += 16) {
		u32 k = n - i < 16 ? n - i : 16;
		b4(0); b1(k); b1(2); b1(i + k == n); b1(0); b4('0' | '0' << 8); bz(32);
		for (u32 j = 0; j < k; j++) {
			int p = power2(ch[i + j]); if (p > 63) p = 63;
			b1(ch[i + j]); memset(mb + mn, p, 69); memset(mb + mn, 63, 4); for (int v = 0; v < 4; v++) memset(mb + mn + 29 + 12 * v + 10, 63, v < 3 ? 2 : 0); mn += 69;
		}
		mcu(CE(0x5d), 0);
	}
}
static int chan_info(int cmd, int why)
{
	b1(cur[0]); b1(cur[1]); b1(cur[2]); b1(2); b1(3); b1(why); bz(14); memset(mb + mn, power2(cur[0]) - 6, 53); mn += 53; bz(3);
	return mcu(cmd, 1);
}
static void counters_reset(void) { for (int i = 0; i < 4; i++) { rr(0x2d0a8 + 4 * i); } rr(MIB_BUSY); rr(0x2d098); rr(0x2d09c); set(MIB_TIME0, BIT(31)); set(MIB_AIRTIME0, BIT(31)); }
static void mac_init(void)
{
	set(0x20000, BIT(25) | BIT(31));                        /* clocks */
	rmw(TMAC + 0x9c, 15u << 28, 2u << 30);                  /* which carrier sense counts */
	wr(AGG + 0x70, 0x04b00496);                             /* rates of BAR and CF-End */
	wr(AGG + 0x18, 0x11112227); wr(AGG + 0x1c, 0x11111111); /* tries per step of the rate table before going up or down */
	rmw(DMA_RCFR0, BIT(19), 0);
	rmw(TMAC + 0xf4, 0xf03f, 0x3f | 3 << 12 | BIT(17) | BIT(18));
	b1(1); bz(3); b4(0x92b); b4(2); mcu(EXT(0x3e), 1);      /* RTS threshold */
	set(PHY + 0x22f0, BIT(19)); rmw(PHY + 0x22f0, 0x1ff << 20, 0x13c << 20); rmw(PHY + 0x234c, 0xff << 1, 0x92 << 1);      /* sensitivity */
	set(AGG + 0xfc, BIT(3)); wr(AGG + 0x10, 0x00490200);
	for (int w = 0; w < NW; w++) wt_update(w, WU_ADM_CLEAR);
	set(MIB_TIME0, BIT(30)); set(MIB_AIRTIME0, BIT(30));
	wr(DMA_DCR0, 3072 << 2 | BIT(16) | BIT(17) | BIT(19));       /* takes A-MSDUs apart; headers would be translated, but no client's entry allows it */
	rmw(PFCR, BIT(9), 0); set(MIB_SCR0, BIT(21));
	wr(AGG + 0x160, 0x5c341c02); wr(AGG + 0x164, 0x70708040);
	b1(1); b1(1); bz(3); b1(1); b2(0x888e); mcu(EXT(0x47), 0);
	set(PHY + 0x1900, BIT(9)); set(PHY + 0x1d00, BIT(9));   /* no low-power beacon mode */
}
int wifi5_init(const u8 *cal)
{
	static const u8 cw[8][5] = { { 7, 4, 10, 0 }, { 3, 4, 6, 0 }, { 1, 3, 4, 94 }, { 1, 2, 3, 47 }, { 7, 4, 10, 0 }, { 3, 4, 10, 0 }, { 2, 3, 4, 94 }, { 2, 2, 3, 47 } };
	int r;
	up = partial = away = 0; fails = n_bad = 0; sent2 = -1; nap = upif = 0; ln = mn = amn = 0; memset(cl, 0, sizeof cl); memset(owner, 0, sizeof owner); memset(hash, 0, sizeof hash);
	if ((r = hw5_init(cal))) return r;                      /* sends the calibration too */
	ee = hw5_eeprom();
	if (hw5_fw != 3) { logf_("wifi5: this needs the offload firmware (version 3), not %d", hw5_fw); hw5_off(); return -1; }
	mac_init();
	b1(0); b1(4); bz(6); mcu(EXT(0x32), 1);                 /* empty client table */
	b1(1); bz(3); mcu(EXT(0x46), 1);                        /* MAC on */
	set(PHY + 0x2230, BIT(18) | BIT(29)); set(PHY + 0x414, 5 << 12);        /* noise measurement */
	domain(); rate_power(); sent2 = cap2; chan_info(EXT(0x4e), 0); counters_reset();
	wr(RFCR, BIT(1) | BIT(13) | BIT(14) | BIT(15) | BIT(18) | BIT(20));     /* hear everything readable; not frames for other stations, not control frames */
	set(RFCR + 4, 0x1f0);
	bz(260); mcu(EXT(0x45), 1);                             /* one radio, not two */
	for (int q = 0; q < 8; q++) { b4(1); b1(q); b1(15); b1(cw[q][0]); b1(cw[q][1]); b2(cw[q][2]); b2(cw[q][3]); mcu(EXT(0x27), 1); }        /* second set: as a station */
	if (n_bad) { hw5_off(); return -1; }
	up = 1; return 0;
}
void wifi5_off(void) { up = 0; hw5_off(); }
int wifi5_channel(int ch, int width, int centre)
{
	int r, g = ch < 149 ? (ch - 36) & 15 : (ch - 149) & 15, base = ch - g;
	if (!up) return -1;
	if (!centre) centre = width == 80 ? base + 6 : width == 40 ? base + (g & 8) + 2 : ch;
	cur[0] = ch; cur[1] = centre; cur[2] = width == 80 ? 2 : width == 40;
	if (sent2 != cap2) { rate_power(); sent2 = cap2; }
	partial = away; r = chan_info(EXT(8), away ? 9 : 0);                    /* 9: only listening, the firmware skips part of the calibration */
	set(ARB_SCR, BIT(8) | BIT(9)); board_udelay(1);
	wr(TMAC + 0x90, 48 << 16 | 231); wr(TMAC + 0x94, 28 << 16 | 60); wr(TMAC + 0xa4, 360 | 2 << 10 | 16 << 16 | 9 << 24);
	rmw(AGG + 0x70, 0xfff << 4, 0x49 << 4); rmw(ARB_SCR, BIT(8) | BIT(9), 0);
	rmw(PHY + 0x414, 7 << 20, 0); set(PHY + 0x414, BIT(20) | BIT(22));
	b1(0); b1(1); b2(0); mcu(EXT(0x58), 1);                 /* use the power limits */
	counters_reset();
	if (!away) { for (int b = 0; b < nap; b++) rlm(b); if (upif == 2) rlm(UP); }
	return r;
}

/* ---- receive ---- */
static void hand(const u8 *f, u32 n, const struct rxinfo *r)
{
	int now = !busy && (f[0] & 0x0c ? 1 : f[0] == 0x80 || f[0] == 0x40 || f[0] == 0x50); struct held h = { n, *r };
	n_rx++; wifi5_frames++;
	if (now) { direct++; wifi5_rx(f, n, r); direct--; return; }
	if (ln + sizeof h + n + 3 > sizeof later) { n_lost++; return; }
	memcpy(later + ln, &h, sizeof h); memcpy(later + ln + sizeof h, f, n); ln += sizeof h + ((n + 3) & ~3u);
}
static void drain(void)
{
	busy++;
	for (u32 o = 0; o < ln;) { struct held h; memcpy(&h, later + o, sizeof h); wifi5_rx(later + o + sizeof h, h.n, &h.r); o += sizeof h + ((h.n + 3) & ~3u); }       /* grows meanwhile */
	ln = 0; busy--;
}
/* the radio delivers the parts of an A-MSDU one by one, each with the 802.11 header; the rest of the program wants it whole: the parts share one packet number */
static void part(const u8 *f, u32 h, u32 n, const struct rxinfo *r, int which)          /* header, its length; after 2 more bytes the part, n */
{
	u32 l, o; const u8 *p = f + h + 2;
	if (n < 14 || (f[0] & 0x8c) != 0x88 || (l = 14 + (p[12] << 8 | p[13])) > n) { amn = 0; return; }
	if (which == 3) { memcpy(am, f, h); am[h - 2] |= 0x80; amn = amh = h; amr = *r; }
	else if (!amn || amh != h || memcmp(am + 10, f + 10, 6) || am[22] != f[22] || am[23] != f[23] || amr.pn_lo != r->pn_lo || amr.wcid != r->wcid) { amn = 0; return; }  /* a part is missing */
	o = h + ((amn - h + 3) & ~3u);
	if (o + l > sizeof am) { amn = 0; return; }
	memset(am + amn, 0, o - amn); memcpy(am + o, p, l); amn = o + l;
	if (which == 1) { u32 k = amn; amn = 0; hand(am, k, &amr); }
}
void mac5_rx(const u8 *b, u32 n)
{
	const u32 *w = (const void *)b; const u8 *e; struct rxinfo r = { 0 }; u32 d0, d1, d2, ty, id;
	if (n < 8) return;
	d0 = w[0]; ty = d0 >> 29; if (ty == 7 && F(d0, 19, 16) == 1) ty = 2;    /* a frame that went through the firmware */
	if (ty == 0) {                          /* delivery reports asked for with TX_REPORT */
		const u32 *z = w + n / 4;
		for (w++; w + 7 <= z; w += 7) if (!busy && w[0] >> 24 == 10 && !(w[0] & BIT(18)) && ((w[1] & BIT(8)) || !(w[0] & BIT(17)))) {
			direct++; wifi5_sent(w[2] >> 24, w[3] >> 29 >> 1, F(w[3], 28, 24), !(w[0] & BIT(16)), w[0] & 0xfff); direct--;
		}
		return;
	}
	if (ty == 6) {                          /* these frames are sent, or given up */
		u32 k = F(d0, 22, 16);
		for (u32 i = 0; i < k && 12 + 4 * i <= n; i++) { u32 t = w[2 + i] & 0x7fff; if (t < sizeof owner && cl[owner[t]].out) { cl[owner[t]].out--; moved[owner[t]] = now_ms(); } if (t < sizeof owner) owner[t] = 0; }
		return;
	}
	if (ty != 2 || n < 16) return;
	d1 = w[1]; d2 = w[2]; if ((d0 & 0xffff) < n) n = d0 & 0xffff;
	e = b + n;
	if (d2 & (BIT(17) | BIT(20) | BIT(21) | BIT(23) | BIT(24)) || d1 & BIT(23)) return;  /* damaged, wrong key, too long, translated */
	r.chan = F(d1, 15, 8); r.wcid = id = d2 & 255; r.unicast = F(d1, 2, 1) == 1;
	if (!r.wcid) r.wcid = 127; else if (r.wcid > 26) r.wcid += 95;          /* numbers as in wifi2.h */
	r.decrypted = F(d2, 15, 12) && !(d2 & (BIT(18) | BIT(19)));
	w += 4; if (d0 & BIT(28)) w += 4;
	if (d0 & BIT(25)) { if ((const u8 *)(w + 4) > e) return; if (r.decrypted) { r.pn_lo = w[0]; r.pn_hi = w[1] & 0xffff; } w += 4; }
	if (d0 & BIT(26)) w += 2;
	if (d0 & BIT(27)) {
		if ((const u8 *)(w + 6) + 12 > e) return;
		u32 v = w[0], m = F(v, 14, 12); int x = ((int)(w[3] & 255) - 220) >> 1, y = ((int)F(w[3], 15, 8) - 220) >> 1;
		r.rssi = x > y ? x : y; r.ht = m == 4 ? 2 : m >= 2; r.rate = v & 0x7f;
		if (r.ht) r.rate = (m == 4 ? (v & 15) | (w[1] >> 27 & 1) << 4 : v & 31) | F(v, 16, 15) << 5 | (v >> 19 & 1) << 7;
		w += 6; if (id && id < NW) { cl[id].rssi = r.rssi; cl[id].ht = r.ht; cl[id].rate = r.rate; }
	} else {                                /* Linux takes frames without the receive vector too: signal and rate stay as they were */
		n_novec++; if ((const u8 *)w + 12 > e) return;
		if (id && id < NW && cl[id].rssi) { r.rssi = cl[id].rssi; r.ht = cl[id].ht; r.rate = cl[id].rate; } else { r.rssi = -80; r.rate = W5_LOWEST & 15; }
	}
	b = (const u8 *)w + (d1 & BIT(22) ? 2 : 0); if (e < b + 10) return;
	if (F(d1, 25, 24)) { u32 h = (b[1] & 3) == 3 ? 32 : 26; if (e >= b + h + 2) part(b, h, e - b - h - 2, &r, F(d1, 25, 24)); return; }
	if ((b[0] & 0x0c) == 8 && r.wcid < 26) cl[r.wcid].ps = b[1] >> 4 & 1;
	hand(b, e - b, &r);
}

/* ---- send ---- */
static u32 fix(u32 v) { return v & 0x1c0 ? v : (v & ~0x1fffu) | W5_LOWEST; }    /* no 802.11b in this band */
static void txd(u32 *w, const u8 *f, u32 n, int q, int fmt, int b, int wcid, u32 rate, u32 fl, int prot, int tries)
{
	u32 hl = (f[0] & 0x0c) == 8 ? 24 + (f[0] & 0x80 ? 2 : 0) + ((f[1] & 3) == 3 ? 6 : 0) : 24, qos = (f[0] & 0x8c) == 0x88, t = (f[0] >> 2 & 3) << 4 | f[0] >> 4;
	w[0] = (n + 32) | (u32)q << 26;
	w[1] = (u32)omac(b) << 26 | fmt << 24 | (qos ? f[hl - 2] & 7 : 0) << 21 | BIT(15) | 2 << 13 | hl / 2 << 8 | wcid;
	w[2] = t | (f[4] & 1) << 10 | (fl & TX_AGG ? 0 : BIT(29));
	w[3] = tries << 11 | (prot ? 2 : 0) | !!(fl & TX_NOACK);
	w[4] = w[5] = w[6] = 0; w[7] = t << 16 | 0x18 << 11;
	if (qos) w[3] |= BIT(31) | (f[22] | f[23] << 8) >> 4 << 16;        /* our own numbers, block acknowledgements are agreed with them */
	if (rate) { rate = fix(rate); w[2] |= BIT(31); w[6] = BIT(2) | F(rate, 14, 13) | (rate & 0xfff) << 16 | (rate & W5_SGI ? BIT(30) : 0); }
}
static int held(void) { int n = 0; for (int i = 1; i < NW; i++) if (i > 26 || cl[i].ps) n += cl[i].out; return n; }    /* places taken by frames for sleepers, broadcasts included */
#define HOLD 64
int wifi5_tx(int q, int wcid, const u8 *f, u32 n, u32 rate, u32 fl, const u8 *pn)
{
	u32 w[8]; int b = NR(fl >> 8 & 15), id = 0, mg = q == 4;
	if (!up || n > 1696 || n < 24 || b > UP) return -1;
	wcid = wcid == 127 ? 0 : wcid > 26 ? ROW(wcid - 95) : wcid;
	if (wcid < 0 || wcid >= NW) return -1;
	/* the radio keeps what it cannot deliver yet, and has only 128 places. Those asleep and the broadcasts get half of them at most, and nobody more than what he leaves for the others */
	int most = 100; if (wcid > 26 || cl[wcid].ps) { most = HOLD - held(); if (most > (wcid > 26 ? 24 : 16)) most = wcid > 26 ? 24 : 16; }
	/* awake, but nothing gets through: out of reach most likely. It must not take the places of the others, 100 were held for one that had walked away */
	if (wcid && wcid < 25 && most > 24 && cl[wcid].out >= 24 && now_ms() - moved[wcid] > 200) most = 24;
	if (cl[wcid].out >= most) { n_full++; return -1; }
	if (q > 4) q = 1;               /* after-beacon broadcasts: the firmware holds them itself while somebody sleeps */
	txd(w, f, n, mg ? 16 : q + (b == UP ? 4 : 0), 0, b, wcid, rate, fl, !!pn, rate ? 8 : 16);
	w[5] = BIT(13) | (fl & TX_REPORT ? BIT(10) | 10 : 0);   /* the power-save bit in the header is ours */
	if (pn) { w[3] |= BIT(30); w[4] = pn[0] | pn[1] << 8 | pn[2] << 16 | (u32)pn[3] << 24; w[5] |= (u32)(pn[4] | pn[5] << 8) << 16; }
	if (hw5_tx(mg, (const u8 *)w, 32, f, n, &id)) { n_full++; return -1; }
	if ((u32)id < sizeof owner) { owner[id] = wcid; if (wcid && !cl[wcid].out++) moved[wcid] = now_ms(); }
	n_tx[mg ? 1 : q == 1 && f[4] & 1 ? 2 : 0]++; return 0;
}

/* ---- access point ---- */
static void beacon(int b, const u8 *f, u32 n)           /* n 0: no beacon */
{
	u32 at = mn = 0, t = 36, h = 0x811c9dc5, i;
	b4(b); b2(7); b2(526); at = mn; b2(0); b4(0); b1(!!n); b1(0); b2(0);
	if (n) {
		u32 w[8], l;
		while (t + 2 <= n && f[t] != 5) t += 2 + f[t + 1];
		if (t + 6 > n || f[t + 1] < 4 || n > 480) { mn = 0; return; }
		l = 2 + f[t + 1]; if (t + l > n) { mn = 0; return; }
		n -= l - 6;             /* the TIM as small as it gets: the firmware fills it in */
		txd(w, f, n, 18, 3, b, 0, W5_LOWEST, TX_NOACK, 0, 31);
		mb[at] = 32 + t; mb[at + 1] = (32 + t) >> 8; mb[at + 8] = 32 + n; mb[at + 9] = (32 + n) >> 8;
		bn(w, 32); bn(f, t); b2(5 | 4 << 8); b1(0); b1(f[t + 3]); b2(0); bn(f + t + l, n - t - 6);
	}
	bz(4 + 526 - mn);
	for (i = 0; i < mn; i++) h = (h ^ mb[i]) * 0x01000193;
	if (h == hash[b]) { mn = 0; return; }
	hash[b] = mcu(BSS_INFO, 1) ? 0 : h; n_bcn++;
}
static void beacon_poll(void)
{
	if (now_ms() - bat < btu) return;
	bat = now_ms();
	for (int b = 0; b < nap; b++) { const u8 *f; u32 n = wifi5_beacon(b, &f); if (n) beacon(b, f, n); wifi5_afterbeacon(b); }
}
static void iface(int b, const u8 *m) { memcpy(mac[b], m, 6); wt_update(31 - b, WU_ADM_CLEAR); dev_info(b, 1); bss_basic(b, 1, 0); }
static void iface_off(int b, const u8 *id) { bss_basic(b, 0, id); sta_rec(b, 31 - b, 0, 0, 0, 0, 0); bss_basic(b, 0, 0); dev_info(b, 0); }
/* start sending beacons for n networks; n = 0 stops them */
void wifi5_ap(const u8 *const *m, int n, int tu)
{
	if (!up) return;
	for (int b = 0; b < nap; b++) { beacon(b, 0, 0); iface_off(b, mac[b]); }
	nap = 0; btu = tu; if (n > UP) logf_("wifi5: %d networks asked for, this radio carries %d", n, UP);
	for (int b = 0; b < n && b < UP; b++) { iface(b, m[b]); bss_basic(b, 1, mac[b]); sta_rec(b, 31 - b, 0, 1, 0, 0, 0); hash[b] = 0; }
	nap = n < UP ? n : UP; bat = now_ms() - tu;
}
void wifi5_away(int on)
{
	if (!up || away == on) return;
	away = on; if (on) { for (int b = 0; b < nap; b++) beacon(b, 0, 0); }
	else if (partial) wifi5_channel(cur[0], cur[2] ? cur[2] * 40 : 20, cur[1]);    /* back home before this call: once more, with all of the calibration */
	bat = now_ms() - btu;
}
void wifi5_station(const u8 *m, const u8 *id)
{
	if (!up) return;
	if (cl[25].on) wifi5_client(25, 0, UP);
	if (upif) { iface_off(UP, above); upif = 0; }
	if (!m) return;
	memcpy(above, id, 6); iface(UP, m); upif = 1;
}

/* ---- clients ---- */
void wifi5_client(int w, const u8 *m, int b)
{
	if (!up || w < 1 || w > 25) return;
	b = NR(b);
	if (cl[w].on) {
		if (cl[w].out) { logf_("wifi5: place %d goes with %d frames still in the chip%s", w, cl[w].out, cl[w].ps ? ", asleep" : ""); hw5_queues(); }
		cl[w].on = cl[w].ps = cl[w].out = 0; cl[w].rssi = 0; for (u32 i = 0; i < sizeof owner; i++) if (owner[i] == w) owner[i] = 0;
		sta_rec(cl[w].bss, w, cl[w].mac, 0, 1, 0, 0); wt_update(w, WU_ADM_CLEAR);
		if (cl[w].bss == UP) { bss_basic(UP, 0, above); upif = 1; }
	}
	if (!m) return;
	memcpy(cl[w].mac, m, 6); cl[w].bss = b; cl[w].on = 1;
	if (b == UP) { memcpy(above, m, 6); bss_basic(UP, 1, above); upif = 2; }
	wt_update(w, WU_ADM_CLEAR); sta_rec(b, w, cl[w].mac, 1, 0, 0, 0);
}
void wifi5_ht(int w, const u8 *ht, const u8 *vht)
{
	if (!up || w < 1 || w > 25 || !cl[w].on) return;
	sta_rec(cl[w].bss, w, cl[w].mac, 0, 1, 0, 0); wt_update(w, WU_ADM_CLEAR);
	sta_rec(cl[w].bss, w, cl[w].mac, 1, 1, ht, ht ? vht : 0);
}
static void key(int w, int idx, const u8 *k, int bip)
{
	u32 a = WT(w), d[8], w0, w1; int two;
	wt_wait(); w0 = rr(a); w1 = rr(a + 4); two = F(rr(a + 8), 7, 4) == 4 && w0 & BIT(26) ? 1 : 0;   /* a data key is there already */
	for (int i = 0; i < 8; i++) d[i] = rr(a + 120 + 4 * i);
	memcpy(d + (bip ? 4 : 0), k, 16);
	if (!(bip && two)) rmw(a + 8, 0xf0, (bip ? 6 : 4) << 4);
	for (int i = 0; i < 8; i++) wr(a + 120 + 4 * i, d[i]);
	w0 |= BIT(26); if (bip) w0 |= BIT(27); else if (!(w0 & BIT(27) && F(rr(a + 8), 7, 4) == 6)) w0 &= ~BIT(27);
	if (!(bip && two)) w0 = (w0 & ~(3u << 23)) | (idx & 3) << 23;
	wr(RICR0, w0); wr(RICR0 + 4, w1); wt_update(w, WU_RXINFO);
}
void wifi5_key(int w, int idx, const u8 *k)
{
	if (!up || w == 127) return;
	if (w > 26) { w = ROW(w - 95); if (31 - w < nap) bss_basic(31 - w, 1, mac[31 - w]); }
	if (w < 0 || w >= NW) return;
	key(w, idx, k, 0);
}
void wifi5_bip(int b, int idx, const u8 *k) { if (up && b >= 0 && b < nap) key(31 - b, idx, k, 1); }
void wifi5_rates(int w, const u16 *r)
{
	u32 a = WT(w), v[4], bw, w27, w5;
	if (!up || w < 1 || w > 25) return;
	for (int i = 0; i < 4; i++) v[i] = fix(r[i]) & 0xfff;
	bw = r[0] >> 13 & 3;
	wt_wait(); w27 = (rr(a + 108) & ~0x60u) | bw << 5;
	w5 = (rr(a + 20) & ~(0x3000u | 0xe0u | 0xff800000u)) | bw << 12 | (bw ? 6 : 7) << 5;
	wr(RIUCR0, w5); wr(RIUCR0 + 4, v[0] | v[0] << 12 | v[1] << 24); wr(RIUCR0 + 8, v[1] >> 8 | v[1] << 4 | v[2] << 16 | v[2] << 28); wr(RIUCR0 + 12, v[2] >> 4 | v[3] << 8 | v[3] << 20);
	wr(WTBL_UPDATE, w | WU_RATE | WU_TX_CLEAR); wr(a + 108, w27); wt_wait();
}
static void ba_rec(int w, int tid, int ty, int ssn, int n) { sta_hdr(cl[w].bss, w, 1); b2(6); b2(12); b1(tid); b1(ty); b1(0); b1(n ? 1 << tid : 0); b2(ssn); b2(n); mcu(STA_REC, 1); }
static void ba_wt(int w, int tid, int ty, int ssn, int n)
{
	static const u8 sz[] = { 4, 8, 12, 24, 36, 48, 54, 64 }; int i = 7;
	sta_hdr(cl[w].bss, w, 1); b2(13); b2(40); b1(w); b1(2); b2(1); b4(0); b2(8); b2(28); b1(tid); b1(ty); b2(0);
	if (ty == 1) { while (i && sz[i] > n) i--; b2(ssn); b1(!!n); b1(n ? i : 0); b2(n); bz(14); }
	else { b4(0); b2(0); bn(cl[w].mac, 6); b1(tid); b1(0); b1(1); bz(5); }
	mcu(STA_REC, 1);
}
void wifi5_ba_rx(int w, int tid, int ssn, int n) { if (!up || w < 1 || w > 25 || !cl[w].on) return; if (!n) ssn = 0; ba_rec(w, tid, 2, ssn, n); if (n) ba_wt(w, tid, 2, ssn, n); }
void wifi5_ba_tx(int w, int tid, int ssn, int n) { if (!up || w < 1 || w > 25 || !cl[w].on) return; if (!n) ssn = 0; ba_wt(w, tid, 1, ssn, n); ba_rec(w, tid, 1, ssn, n); }

/* ---- the rest ---- */
void wifi5_poll(void)
{
	static int inside; if (inside || busy || !up) return;   /* a frame being handled may lead back here (password hashing calls idle) */
	inside = 1; drain(); hw5_poll(); drain();
	if (nap && !away) beacon_poll();
	inside = 0;
}
u32 wifi5_caps(u8 h[26], u8 v[12])
{
	memset(h, 0, 26); memset(v, 0, 12);
	h[0] = 0x2d | (cur[2] ? 0x42 : 0); h[1] = 1; h[2] = 3; h[3] = h[4] = 255; h[15] = 1;    /* LDPC, short guard, one stream of STBC received, 64 KB aggregates, MCS 0-15 */
	v[0] = 0x30; v[1] = 1; v[2] = 0x80; v[3] = 3; v[4] = v[8] = 0xfa; v[5] = v[9] = 255;     /* LDPC, short guard, STBC, 1 MB aggregates, two streams up to MCS 9 */
	return cur[2] == 2 ? 12 : 0;
}
void wifi5_power(int half_dbm) { cap2 = half_dbm; }
int wifi5_dbm(void) { return ee ? power2(cur[0]) / 2 : 0; }
u32 wifi5_busy(void) { return up ? rr(MIB_BUSY) & 0xffffff : 0; }       /* clears itself */
void wifi5_air(u32 *tx, u32 *rx, u32 *other)
{
	static u32 was; u32 v; *tx = *rx = *other = 0; if (!up) return;
	*tx = rr(0x2d098) & 0xffffff; *rx = rr(0x2d09c) & 0xffffff; v = rr(0x253d8) & 0xffffff; *other = (v - was) & 0xffffff; was = v;        /* the last one runs on, the others clear themselves */
}
int wifi5_noise(void)
{
	static const u8 p[] = { 92, 89, 86, 83, 80, 75, 70, 65, 60, 55, 52 }; u32 s = 0, n = 0;
	if (up) for (int i = 0; i < 11; i++) { u32 v = rr(PHY + 0x2600 + 4 * i); s += v * p[i]; n += v; }
	return n ? -(int)(s / n) : 0;
}
u32 wifi5_rxrate(const struct rxinfo *r)
{
	u32 x = r->rate; if (!r->ht) return W5_OFDM(x & 15);
	return (r->ht == 1 ? W5_HT(x & 31) : W5_VHT((x >> 4 & 1) + 1, x & 15)) | W5_BW(x >> 5 & 3) | (x & 128 ? W5_SGI : 0);
}
u32 wifi5_kbps(u32 r)
{
	static const u32 o[8] = { 48000, 24000, 12000, 6000, 54000, 36000, 18000, 9000 }; static const u16 k[10] = { 65, 130, 195, 260, 390, 520, 585, 650, 780, 867 };
	u32 m = r >> 6 & 7, i = m == 4 ? r & 63 : r & 7, v; if (m < 2) return o[r & 7];
	if (i > 9) return 0;
	v = k[i] * 100 * ((r >> 9 & 3) + 1); if (F(r, 14, 13)) v = v / 52 * (F(r, 14, 13) == 2 ? 234 : 108);
	return r & W5_SGI ? v / 9 * 10 : v;
}
void wifi5_counts(void) { logf_("wifi5: %lu data, %lu broadcast, %lu management sent, %lu dropped, %lu received (%lu lost, %lu without signal data), %lu beacon updates, %lu failed commands", (unsigned long)n_tx[0], (unsigned long)n_tx[2], (unsigned long)n_tx[1], (unsigned long)n_full, (unsigned long)n_rx, (unsigned long)n_lost, (unsigned long)n_novec, (unsigned long)n_bcn, (unsigned long)n_bad); if (up) hw5_queues();
	char t[120] = ""; int k = 0; for (int i = 0; i < NW; i++) if (cl[i].out && k < 100) k += sprintf(t + k, " %d=%d%s", i, cl[i].out, cl[i].ps ? "s" : "");
	if (k) logf_("wifi5: frames in the chip by place:%s", t); }
int wifi5_stuck(void)
{
	if (!up || (!hw5_stuck(held()) && fails <= 3)) return 0;
	for (int i = 0; i < NW; i++) if (cl[i].out || cl[i].on) logf_("wifi5: place %d, network %d: %d frames in the chip%s%s", i, cl[i].bss, cl[i].out, cl[i].ps ? ", asleep" : "", i > 26 ? ", broadcasts" : cl[i].on ? "" : ", gone");
	return 1;
}
