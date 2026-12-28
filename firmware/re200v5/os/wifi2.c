/* SPDX-License-Identifier: ISC */
/* 2.4 GHz radio inside the MT7628, after Linux's mt7603 driver (Copyright Felix Fietkau and others, ISC). */
#include "wifi2.h"
#include "net.h"
#include "accel.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define BIT(n) (1u << (n))
#define GENMASK(h, l) ((~0u >> (31 - (h))) & (~0u << (l)))
#define FIELD_PREP(m, v) (((u32)(v) << __builtin_ctz(m)) & (m))
#define FIELD_GET(m, v) (((v) & (m)) >> __builtin_ctz(m))
#define MT7603_WTBL_SIZE 128
#define WTBL_RESERVED (MT7603_WTBL_SIZE - 1)
#include "radio/mt7603_regs.h"
#include "radio/mt7603_mac.h"
#define UNC(p) ((void *)(((u32)(p) & 0x1fffffff) | 0xa0000000u))
#define PHYS(p) ((u32)(p) & 0x1fffffff)

#define AGGL(n) (((n) + 1) * 4)

static u32 map(u32 a)
{
	if (a < 0x100000) return a;
	*(volatile u32 *)(0xb0300000u + MT_MCU_PCIE_REMAP_2) = a & MT_MCU_PCIE_REMAP_2_BASE;
	return MT_PCIE_REMAP_BASE_2 + (a & MT_MCU_PCIE_REMAP_2_OFFSET);
}
static u32 rr(u32 a) { return *(volatile u32 *)(0xb0300000u + map(a)); }
static void wr(u32 a, u32 v) { *(volatile u32 *)(0xb0300000u + map(a)) = v; }
static void rmw(u32 a, u32 clr, u32 set) { wr(a, (rr(a) & ~clr) | set); }
static void set(u32 a, u32 v) { rmw(a, 0, v); }
static void clear(u32 a, u32 v) { rmw(a, v, 0); }
static void field(u32 a, u32 m, u32 v) { rmw(a, m, FIELD_PREP(m, v)); }
static int poll(u32 a, u32 m, u32 v, u32 us) { for (;;) { if ((rr(a) & m) == v) return 1; if (us < 10) return 0; us -= 10; board_udelay(10); } }

static const u8 *ee; static int8_t rssi_off[2]; static int running, tx_limit;
static const u8 fw[] __attribute__((aligned(4))) = {
#include "radio/mt7628_e2.inc"
};

/* ---- DMA rings ---- */
struct desc { volatile u32 buf0, ctrl, buf1, info; };
#define NRX 128
#define NTX 128
#define BUF 4096
struct ring { u32 reg, n, i; struct desc *d; u8 *b; };
static struct desc rd0[NRX] __attribute__((aligned(32))), rd1[16] __attribute__((aligned(32))), td[9][NTX] __attribute__((aligned(32)));
static u8 rb0[NRX][BUF] __attribute__((aligned(32))), rb1[16][BUF] __attribute__((aligned(32))), mb[4][4096 + 64] __attribute__((aligned(32)));
static struct ring rx[2] = { { MT_RX_RING_BASE, NRX, 0, rd0, rb0[0] }, { MT_RX_RING_BASE + 16, 16, 0, rd1, rb1[0] } };
static u32 txi[9], cap2 = 255;
static u8 tb[9][NTX][1728] __attribute__((aligned(32)));
/* The chip has four address slots, and a fifth would overwrite the first. As a station (network number 4) we take the last one, so at most
 * three networks are served meanwhile. */
#define UPSLOT 3
static int nap, away;
static u32 tx_n[9], tx_full;

static void mac_start(void) { clear(MT_ARB_SCR, MT_ARB_SCR_TX_DISABLE | MT_ARB_SCR_RX_DISABLE); wr(MT_WF_ARB_TX_START_0, ~0u); set(MT_WF_ARB_RQCR, MT_WF_ARB_RQCR_RX_START); }
static void mac_stop(void) { set(MT_ARB_SCR, MT_ARB_SCR_TX_DISABLE | MT_ARB_SCR_RX_DISABLE); wr(MT_WF_ARB_TX_START_0, 0); clear(MT_WF_ARB_RQCR, MT_WF_ARB_RQCR_RX_START); }
static void dma_init(void)
{
	u32 a = MT_CLIENT_BASE_PHYS_ADDR + MT_CLIENT_RESET_TX;
	board_flush();  /* the start code cleared these buffers through the cache; from here on they are only used around it */
	clear(MT_WPDMA_GLO_CFG, MT_WPDMA_GLO_CFG_TX_DMA_EN | MT_WPDMA_GLO_CFG_RX_DMA_EN | MT_WPDMA_GLO_CFG_DMA_BURST_SIZE | MT_WPDMA_GLO_CFG_TX_WRITEBACK_DONE);
	wr(MT_WPDMA_RST_IDX, ~0u);
	clear(a, MT_CLIENT_RESET_TX_R_E_1 | MT_CLIENT_RESET_TX_R_E_2 | MT_CLIENT_RESET_TX_R_E_1_S | MT_CLIENT_RESET_TX_R_E_2_S);
	set(MT_WPDMA_GLO_CFG, MT_WPDMA_GLO_CFG_FORCE_TX_EOF);
	set(a, MT_CLIENT_RESET_TX_R_E_1); poll(a, MT_CLIENT_RESET_TX_R_E_1_S, MT_CLIENT_RESET_TX_R_E_1_S, 500000);
	set(a, MT_CLIENT_RESET_TX_R_E_2); set(MT_WPDMA_GLO_CFG, MT_WPDMA_GLO_CFG_SW_RESET);
	poll(a, MT_CLIENT_RESET_TX_R_E_2_S, MT_CLIENT_RESET_TX_R_E_2_S, 500000);
	clear(a, MT_CLIENT_RESET_TX_R_E_1 | MT_CLIENT_RESET_TX_R_E_2);
	for (int q = 0; q < 9; q++) {
		struct desc *d = UNC(td[q]); u32 r = MT_TX_RING_BASE + q * 16;
		if (q == 6) continue;
		for (int i = 0; i < NTX; i++) { d[i].buf0 = d[i].buf1 = d[i].info = 0; d[i].ctrl = BIT(31); }
		wr(r + 8, 0); wr(r + 12, 0); wr(r, PHYS(td[q])); wr(r + 4, NTX); txi[q] = rr(r + 12);
	}
	for (int q = 0; q < 2; q++) {
		struct ring *x = &rx[q]; struct desc *d = UNC(x->d);
		for (u32 i = 0; i < x->n; i++) { d[i].buf0 = PHYS(x->b + i * BUF); d[i].buf1 = d[i].info = 0; d[i].ctrl = BUF << 16; }
		wr(x->reg + 8, 0); wr(x->reg + 12, 0); wr(x->reg, PHYS(x->d)); wr(x->reg + 4, x->n); x->i = 0; wr(x->reg + 8, x->n - 1);
	}
	wr(MT_DELAY_INT_CFG, 0);
}
static int kick(int q, void *buf, u32 n)        /* one buffer: descriptor and frame together */
{
	struct desc *d = (struct desc *)UNC(td[q]) + txi[q]; u32 t0 = now_ms();
	while (!(d->ctrl >> 31)) if (now_ms() - t0 > 100) return -1;
	d->buf0 = PHYS(buf); d->buf1 = 0; d->info = 0; d->ctrl = n << 16 | BIT(30);
	__asm__ volatile("sync");
	txi[q] = (txi[q] + 1) % NTX; wr(MT_TX_RING_BASE + q * 16 + 8, txi[q]);
	return 0;
}

/* ---- commands to the radio's own processor ---- */
static u8 mseq; static int got_seq;
static void step(const char *m) { logf_("wifi: - %s", m); for (int i = 0; i < 30; i++) { board_udelay(1000); if (running) wifi2_poll(); } }
u32 wifi2_frames; static u32 seen[2], last_rx[4];
static void dump(void)
{
	static const u32 r[] = { MT_WPDMA_GLO_CFG, MT_INT_SOURCE_CSR, MT_TX_RING_BASE + 0x50, MT_TX_RING_BASE + 0x54, MT_TX_RING_BASE + 0x58, MT_TX_RING_BASE + 0x5c, MT_RX_RING_BASE + 8, MT_RX_RING_BASE + 12, MT_RX_RING_BASE + 16, MT_RX_RING_BASE + 20, MT_RX_RING_BASE + 24, MT_RX_RING_BASE + 28, MT_SCH_4, MT_TOP_MISC2, MT_PSE_FC_P0, MT_ARB_SCR };
	for (u32 i = 0; i < sizeof r / 4; i += 4) logf_("wifi:   %05lx: %08lx %08lx %08lx %08lx", (unsigned long)r[i], (unsigned long)rr(r[i]), (unsigned long)rr(r[i + 1]), (unsigned long)rr(r[i + 2]), (unsigned long)rr(r[i + 3]));
	struct desc *d = UNC(td[5]); logf_("wifi:   first command: %08lx %08lx; received %lu/%lu, last %08lx %08lx %08lx %08lx", (unsigned long)d->buf0, (unsigned long)d->ctrl, (unsigned long)seen[0], (unsigned long)seen[1], (unsigned long)last_rx[0], (unsigned long)last_rx[1], (unsigned long)last_rx[2], (unsigned long)last_rx[3]);
}
static int mcu(int cmd, const void *p, u32 n, int wait)         /* below 0: boot loader command, else extended command */
{
	static u32 k; u32 hl = running ? 32 : 12, len = hl + n; u8 *b = UNC(mb[k++ & 3]);
	struct desc *old = (struct desc *)UNC(td[MT_TX_HW_QUEUE_MCU]) + (txi[MT_TX_HW_QUEUE_MCU] + NTX - 4) % NTX;
	for (u32 t0 = now_ms(); !(old->ctrl >> 31);) if (now_ms() - t0 > 200) { logf_("wifi: command queue stuck"); return -1; }    /* that one used this buffer */
	if (!(++mseq & 15)) mseq++;
	memset(b, 0, hl); memcpy(b + hl, p, n);
	b[0] = len; b[1] = len >> 8; b[3] = cmd == -0xee ? 0xc0 : 0x80; b[5] = 0xa0; b[7] = mseq & 15;
	if (cmd < 0) { b[4] = -cmd; b[6] = 3; } else { b[4] = 0xed; b[9] = cmd; b[6] = 1; b[11] = 1; }
	got_seq = -1;
	if (kick(MT_TX_HW_QUEUE_MCU, b, len)) { logf_("wifi: command %d not sent", cmd); return -1; }
	if (!wait) return 0;
	for (u32 t0 = now_ms(); now_ms() - t0 < 1000;) { wifi2_poll(); if (got_seq == (mseq & 15)) return 0; }
	logf_("wifi: command %d not answered", cmd); dump(); return -1;
}
static int load_fw(void)
{
	const u8 *t = fw + sizeof fw - 29; u32 dl = (t[25] | t[26] << 8 | t[27] << 16 | (u32)t[28] << 24) + 4;
	logf_("wifi: firmware %.10s %.15s, %lu bytes", t, t + 10, (unsigned long)dl);
	wr(0x50012498, 5); wr(0x50012498, 5); board_udelay(1);
	rmw(MT_SCH_4, MT_SCH_4_FORCE_QID, MT_SCH_4_BYPASS | FIELD_PREP(MT_SCH_4_FORCE_QID, 5));
	if (!(rr(MT_TOP_MISC2) & 2)) {
		if (!poll(MT_TOP_MISC2, 3, 1, 500000)) { logf_("wifi: radio processor not ready (%lx)", (unsigned long)rr(MT_TOP_MISC2)); return -1; }
		u32 a[3] = { 0x100000, dl, BIT(31) }, go[2] = { 1, 0x100000 };
		if (dl > sizeof fw || mcu(-1, a, 12, 1)) return -1;
		for (u32 o = 0; o < dl; o += 4064) if (mcu(-0xee, fw + o, dl - o < 4064 ? dl - o : 4064, 0)) return -1;
		step("firmware sent, starting it"); if (mcu(-2, go, 8, 1)) return -1;
		step("start accepted");
		if (!poll(MT_TOP_MISC2, 2, 2, 500000)) { logf_("wifi: firmware did not start"); return -1; }
	} else logf_("wifi: firmware was already running");
	clear(MT_SCH_4, MT_SCH_4_FORCE_QID | MT_SCH_4_BYPASS); set(MT_SCH_4, BIT(8)); clear(MT_SCH_4, BIT(8));
	running = 1; step("firmware runs"); return 0;
}
static int send_eeprom(void)
{
#define W(a) (a), (a) + 1
#define G(a) W(a), W((a) + 2), W((a) + 4)
	static const u16 f[] = { 0x35, W(0x36), 0x48, 0x50, 0x53, 0x54, 0x55, G(0x56), G(0x5c), W(0xa0), W(0xa2), W(0xa4), W(0xa6), W(0xa8), W(0xaa), W(0xac),
		0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, W(0xc6), W(0xc8), W(0xca), W(0xcc), W(0xce), W(0xd0), W(0xd2), W(0xd4), 0xd6, 0xf4, 0xf5, 0xf6, 0xf7,
		W(0x24), 0x34, 0x39, 0x3b, W(0x42), W(0x9e), 0xf2, W(0xf8), 0xfa, 0x12e, W(0x130), W(0x132), W(0x134), W(0x136), W(0x138), W(0x13a), W(0x13c), W(0x13e) };
	static u8 r[4 + 255 * 4]; u32 n = sizeof f / sizeof *f;
	r[0] = 1; r[1] = n - 1;
	for (u32 i = 0; i < n; i++) { u8 *p = r + 4 + 4 * i; p[0] = f[i]; p[1] = f[i] >> 8; p[2] = ee[f[i]]; }
	return mcu(0x21, r, sizeof r, 1);
}

/* ---- client table ---- */
#define W1(i) (MT_WTBL1_BASE + (i) * MT_WTBL1_SIZE)
#define W2(i) (MT_PCIE_REMAP_BASE_1 + (i) * MT_WTBL2_SIZE)
#define W3(i) (W2(MT7603_WTBL_SIZE) + (i) * MT_WTBL3_SIZE)
#define W4(i) (W3(MT7603_WTBL_SIZE) + (i) * MT_WTBL4_SIZE)
#define ACS 0x000f3defu         /* all four queues of all networks */
static void wt_wait(void) { poll(MT_WTBL_UPDATE, MT_WTBL_UPDATE_BUSY, 0, 5000); }
static void wt_update(int i, u32 m) { rmw(MT_WTBL_UPDATE, MT_WTBL_UPDATE_WLAN_IDX, FIELD_PREP(MT_WTBL_UPDATE_WLAN_IDX, i) | m); wt_wait(); }
static void wt_clear(int i)
{
	u32 a = W1(i);
	wt_wait();
	wr(a, MT_WTBL1_W0_RX_CHECK_A1 | MT_WTBL1_W0_RX_CHECK_A2 | MT_WTBL1_W0_RX_VALID); wr(a + 4, 0); wr(a + 8, 0);
	set(MT_WTBL1_OR, MT_WTBL1_OR_PSM_WRITE);
	wr(a + 12, FIELD_PREP(MT_WTBL1_W3_WTBL2_FRAME_ID, i / 2) | FIELD_PREP(MT_WTBL1_W3_WTBL2_ENTRY_ID, i % 2) | FIELD_PREP(MT_WTBL1_W3_WTBL4_FRAME_ID, MT_WTBL4_OFFSET / 128 + i / 4) | MT_WTBL1_W3_I_PSM | MT_WTBL1_W3_KEEP_I_PSM);
	wr(a + 16, FIELD_PREP(MT_WTBL1_W4_WTBL3_FRAME_ID, MT_WTBL3_OFFSET / 128 + i / 2) | FIELD_PREP(MT_WTBL1_W4_WTBL3_ENTRY_ID, i % 2 * 2) | FIELD_PREP(MT_WTBL1_W4_WTBL4_ENTRY_ID, i % 4));
	clear(MT_WTBL1_OR, MT_WTBL1_OR_PSM_WRITE);
	wr(W2(i) + 60, 0);
	set(MT_WF_ARB_TX_STOP_0, ACS); for (int k = 2; k <= 4; k++) wr(W2(i) + k * 4, 0);
	wt_update(i, MT_WTBL_UPDATE_WTBL2); set(MT_WF_ARB_TX_START_0, ACS);
	wt_update(i, MT_WTBL_UPDATE_RX_COUNT_CLEAR); wt_update(i, MT_WTBL_UPDATE_TX_COUNT_CLEAR); wt_update(i, MT_WTBL_UPDATE_ADM_COUNT_CLEAR);
}
static void wt_init(int i, int vif, const u8 *m)
{
	u32 a = W1(i), w0 = FIELD_PREP(MT_WTBL1_W0_ADDR_HI, m[4] | m[5] << 8);
	if (vif < 0) vif = 0; else w0 |= MT_WTBL1_W0_RX_CHECK_A1;
	w0 |= FIELD_PREP(MT_WTBL1_W0_MUAR_IDX, vif); wt_wait();
	set(a, w0); set(a + 4, m[0] | m[1] << 8 | m[2] << 16 | (u32)m[3] << 24); set(a + 8, MT_WTBL1_W2_ADMISSION_CONTROL);
	set(MT_WF_ARB_TX_STOP_0, ACS); for (int k = 0; k < MT_WTBL2_SIZE; k += 4) wr(W2(i) + k, 0);
	wt_update(i, MT_WTBL_UPDATE_WTBL2); set(MT_WF_ARB_TX_START_0, ACS);
	for (int k = 0; k < MT_WTBL3_SIZE; k += 4) wr(W3(i) + k, 0);
	for (int k = 0; k < MT_WTBL4_SIZE; k += 4) wr(W4(i) + k, 0);
	wt_update(i, MT_WTBL_UPDATE_ADM_COUNT_CLEAR);
}

/* ---- set-up ---- */
static void sched_init(void)
{
	u32 pages = FIELD_GET(MT_PSE_FC_P0_MAX_QUOTA, rr(MT_PSE_FC_P0)), amsdu = 4096 / 128, bcn = 4 * ((512 * 4 + 1792) / 128), cmd = 32, mc = 4 * 1792 / 128;
	wr(MT_PSE_FRP, FIELD_PREP(MT_PSE_FRP_P0, 7) | FIELD_PREP(MT_PSE_FRP_P1, 6) | FIELD_PREP(MT_PSE_FRP_P2_RQ2, 4));
	wr(MT_HIGH_PRIORITY_1, 0x55555553); wr(MT_HIGH_PRIORITY_2, 0x78555555); wr(MT_QUEUE_PRIORITY_1, 0x2b1a096e); wr(MT_QUEUE_PRIORITY_2, 0x785f4d3c); wr(MT_PRIORITY_MASK, ~0u);
	wr(MT_SCH_1, pages | 2 << 28); wr(MT_SCH_2, amsdu);
	for (int i = 0; i <= 4; i++) wr(MT_PAGE_COUNT(i), amsdu);
	wr(MT_PAGE_COUNT(5), cmd); wr(MT_PAGE_COUNT(7), bcn); wr(MT_PAGE_COUNT(8), mc);
	wr(MT_RSV_MAX_THRESH, pages - 5 * amsdu - cmd - bcn - mc); wr(MT_GROUP_THRESH(0), pages); wr(MT_BMAP_0, 0xffff); wr(MT_SCH_4, 0);
	for (int i = 0; i <= 15; i++) wr(MT_TXTIME_THRESH(i), 0xfffff);
	set(MT_SCH_4, BIT(6));
}
static void mac_init(void)
{
	static const u8 bc[6] = { 255, 255, 255, 255, 255, 255 };
	rmw(MT_WF_RMAC_RMCR, MT_WF_RMAC_RMCR_SMPS_MODE | MT_WF_RMAC_RMCR_RX_STREAMS, FIELD_PREP(MT_WF_RMAC_RMCR_SMPS_MODE, 3) | FIELD_PREP(MT_WF_RMAC_RMCR_RX_STREAMS, 3));
	field(MT_TMAC_TCR, MT_TMAC_TCR_TX_STREAMS, 1);
	wr(MT_AGG_BA_SIZE_LIMIT_0, AGGL(0) | AGGL(1) << 8 | AGGL(2) << 16 | AGGL(3) << 24); wr(MT_AGG_BA_SIZE_LIMIT_1, AGGL(4) | AGGL(5) << 8 | AGGL(6) << 16 | (u32)AGGL(7) << 24);
	wr(MT_AGG_LIMIT, 0x18181818); wr(MT_AGG_LIMIT_1, 0x18181818);
	wr(MT_AGG_CONTROL, FIELD_PREP(MT_AGG_CONTROL_BAR_RATE, 0x4b) | FIELD_PREP(MT_AGG_CONTROL_CFEND_RATE, 0x69) | MT_AGG_CONTROL_NO_BA_AR_RULE);
	wr(MT_AGG_RETRY_CONTROL, FIELD_PREP(MT_AGG_RETRY_CONTROL_BAR_LIMIT, 1) | FIELD_PREP(MT_AGG_RETRY_CONTROL_RTS_LIMIT, 15));
	wr(MT_DMA_DCR0, MT_DMA_DCR0_RX_VEC_DROP | FIELD_PREP(MT_DMA_DCR0_MAX_RX_LEN, 4096));
	rmw(MT_DMA_VCFR0, BIT(0), BIT(13)); rmw(MT_DMA_TMCFR0, BIT(0) | BIT(1), BIT(13)); clear(MT_WF_RMAC_TMR_PA, BIT(31));
	set(MT_WF_RMACDR, MT_WF_RMACDR_MAXLEN_20BIT); rmw(MT_WF_RMAC_MAXMINLEN, 0xffffff, 0x19000); wr(MT_WF_RFCR1, 0); set(MT_TMAC_TCR, MT_TMAC_TCR_RX_RIFS_MODE);
	for (int i = 0; i < 5; i++) wr(MT_CLIENT_BASE_PHYS_ADDR + MT_CLIENT_TMAC_INFO_TEMPLATE + 4 * i, i == 1 ? FIELD_PREP(MT_TXD3_REM_TX_COUNT, 15) : i == 3 ? MT_TXD5_SW_POWER_MGMT : 0);
	set(MT_CLIENT_BASE_PHYS_ADDR + MT_CLIENT_RXINF, MT_CLIENT_RXINF_RXSH_GROUPS); set(MT_DMA_DCR1, GENMASK(13, 11));
	field(MT_AGG_PCR_RTS, MT_AGG_PCR_RTS_PKT_THR, 3); set(MT_TMAC_PCR, MT_TMAC_PCR_SPE_EN); field(MT_TXREQ, MT_TXREQ_CCA_SRC_SEL, 2); wr(MT_RXREQ, 4);
	wr(MT_DMA_RCFR0, 0xc0000000);
	wr(MT_DMA_TCFR0, FIELD_PREP(MT_DMA_TCFR_TXS_AGGR_TIMEOUT, 1) | MT_DMA_TCFR_TXS_AGGR_COUNT);
	wr(MT_DMA_TCFR1, FIELD_PREP(MT_DMA_TCFR_TXS_AGGR_TIMEOUT, 1) | MT_DMA_TCFR_TXS_AGGR_COUNT | MT_DMA_TCFR_TXS_BIT_MAP);
	wr(MT_MCU_PCIE_REMAP_1, MT_PSE_WTBL_2_PHYS_ADDR);
	for (int i = 0; i < MT7603_WTBL_SIZE; i++) wt_clear(i);
	wt_init(WTBL_RESERVED, -1, bc);
	field(MT_LPON_BTEIR, MT_LPON_BTEIR_MBSS_MODE, 2); field(MT_WF_RMACDR, MT_WF_RMACDR_MBSSID_MASK, 2);
	wr(MT_AGG_ARUCR, 0x11112227); wr(MT_AGG_ARDCR, 0x11111111);
	wr(MT_AGG_ARCR, FIELD_PREP(MT_AGG_ARCR_RTS_RATE_THR, 2) | MT_AGG_ARCR_RATE_DOWN_RATIO_EN | FIELD_PREP(MT_AGG_ARCR_RATE_DOWN_RATIO, 1) | FIELD_PREP(MT_AGG_ARCR_RATE_UP_EXTRA_TH, 4));
	set(MT_WTBL_RMVTCR, MT_WTBL_RMVTCR_RX_MV_MODE); clear(MT_SEC_SCR, MT_SEC_SCR_MASK_ORDER); clear(MT_SEC_SCR, BIT(18));
	for (int i = 0; i <= 4; i++) field(MT_LPON_SBTOR(i), MT_LPON_SBTOR_TIME_OFFSET, (i + 1) * (20 + 4096));
}
static int s7(int v) { int x = v & 63; return v & 128 ? v & 64 ? x : -x : 0; }
int wifi2_init(const u8 *eeprom)
{
	ee = eeprom;
	logf_("wifi: chip %lx rev %lx", (unsigned long)rr(MT_HW_CHIPID), (unsigned long)rr(MT_HW_REV));
	if ((ee[0] | ee[1] << 8) != 0x7628) { logf_("wifi: no calibration for this radio"); return -1; }
	rssi_off[0] = ee[0x46]; rssi_off[1] = ee[0x47];
	int m = 0; for (int i = 0; i < 14; i++) if (s7(ee[0xa0 + i]) > m) m = s7(ee[0xa0 + i]);
	tx_limit = ee[0x58] & 127; if (tx_limit & 64) tx_limit = -(tx_limit & 63);
	tx_limit += m;
	wr(MT_INT_MASK_CSR, 0); wr(MT_INT_SOURCE_CSR, ~0u);
	dma_init(); wr(MT_WPDMA_GLO_CFG, 0x52000850); mac_start();
	poll(MT_WPDMA_GLO_CFG, MT_WPDMA_GLO_CFG_TX_DMA_BUSY | MT_WPDMA_GLO_CFG_RX_DMA_BUSY, 0, 1000); board_udelay(50);
	set(MT_WPDMA_GLO_CFG, MT_WPDMA_GLO_CFG_TX_DMA_EN | MT_WPDMA_GLO_CFG_RX_DMA_EN | FIELD_PREP(MT_WPDMA_GLO_CFG_DMA_BURST_SIZE, 3) | MT_WPDMA_GLO_CFG_TX_WRITEBACK_DONE);
	for (int i = 0; i < MT7603_WTBL_SIZE; i++) { wr(MT_PSE_RTA, MT_PSE_RTA_BUSY | MT_PSE_RTA_WRITE | FIELD_PREP(MT_PSE_RTA_TAG_ID, i)); poll(MT_PSE_RTA, MT_PSE_RTA_BUSY, 0, 5000); }
	if (load_fw()) return -1;
	sched_init(); step("queues set, sending calibration"); if (send_eeprom()) return -1;
	step("calibration accepted"); mac_init(); step("receiver set up");
	/* hear everything readable; not frames for other stations, not control frames */
	rmw(MT_WF_RFCR, 0x3fffff & ~MT_WF_RFCR_DROP_VERSION, MT_WF_RFCR_DROP_FCSFAIL | MT_WF_RFCR_DROP_CTS | MT_WF_RFCR_DROP_RTS | MT_WF_RFCR_DROP_CTL_RSV | MT_WF_RFCR_DROP_NDPA | MT_WF_RFCR_DROP_OTHER_UC);
	return 0;
}
static void beacons_on(void) { field(MT_ARB_SCR, MT_ARB_SCR_BCNQ_OPMODE_MASK, 1); set(MT_HW_INT_MASK(3), MT_HW_INT3_PRE_TBTT0 | MT_HW_INT3_TBTT0); }
int wifi2_channel(int ch)
{
	u8 q[36] = { ch, ch, 0, 2, 2 }, p[46] = { ch, ee[0x37], ee[0x36], ee[0x58], ee[0x5e] }; int r;
	if (nap) { clear(MT_ARB_SCR, MT_ARB_SCR_BCNQ_OPMODE_MASK); wr(MT_HW_INT_MASK(3), 0); }        /* no beacons during the change */
	mac_stop(); field(MT_AGG_BWCR, MT_AGG_BWCR_BW, 0);
	memset(q + 12, tx_limit - 6 < (int)cap2 ? tx_limit - 6 : (int)cap2, 21);
	memcpy(p + 5, ee + 0xa0, 14); p[19] = ee[0x50]; memcpy(p + 20, ee + 0x59, 3); memcpy(p + 23, ee + 0x5f, 3); memcpy(p + 26, ee + 0xc6, 17);
	r = mcu(8, q, sizeof q, 1) || mcu(0x11, p, 44, 1);
	wr(MT_WF_RMAC_CH_FREQ, (ch - 1) << 1);
	set(MT_ARB_SCR, MT_ARB_SCR_TX_DISABLE | MT_ARB_SCR_RX_DISABLE); board_udelay(1);
	wr(MT_TIMEOUT_CCK, 48 << 16 | 231); wr(MT_TIMEOUT_OFDM, 24 << 16 | 60);
	wr(MT_IFS, FIELD_PREP(MT_IFS_EIFS, 360) | FIELD_PREP(MT_IFS_RIFS, 2) | FIELD_PREP(MT_IFS_SIFS, 10) | FIELD_PREP(MT_IFS_SLOT, 9));
	field(MT_AGG_CONTROL, MT_AGG_CONTROL_CFEND_RATE, 0x69);
	mac_start(); field(MT_RXTD(8), MT_RXTD_8_LOWER_SIGNAL, 0x23);
	clear(MT_MIB_CTL, MT_MIB_CTL_READ_CLR_DIS); set(MT_MIB_CTL, MT_MIB_CTL_CCA_NAV_TX | MT_MIB_CTL_PSCCA_TIME); wifi2_busy();
	if (nap && !away) beacons_on();
	return r;
}

/* ---- receive ---- */
static u32 rx_icv;
static void rx_one(const u8 *b, u32 n)
{
	const u32 *w = (const void *)b, *e = (const void *)(b + (n & ~3u)); struct rxinfo r = { 0 };
	u32 ty = n >= 8 ? FIELD_GET(MT_RXD0_PKT_TYPE, w[0]) : 9;
	if (ty == PKT_TYPE_RX_EVENT) { got_seq = b[5]; return; }
	if (ty == PKT_TYPE_TXS) {       /* delivery reports asked for with TX_REPORT */
		for (w++; w + 5 <= e; w += 5) {
			if (FIELD_GET(MT_TXS4_PID, w[4]) != 10 || w[0] & MT_TXS0_QUEUE_TIMEOUT) continue;
			wifi2_sent(FIELD_GET(MT_TXS3_WCID, w[3]), FIELD_GET(MT_TXS4_LAST_TX_RATE, w[4]) / 2, FIELD_GET(MT_TXS4_TX_COUNT, w[4]), !(w[0] & MT_TXS0_ACK_ERROR_MASK), w[0] & 0xfff);
		}
		return;
	}
	if (ty != PKT_TYPE_NORMAL || n < 16) return;
	u32 d0 = w[0], d1 = w[1], d2 = w[2];
	if (d2 & (MT_RXD2_NORMAL_MAX_LEN_ERROR | MT_RXD2_NORMAL_FCS_ERR) || !(d0 & MT_RXD0_NORMAL_GROUP_3)) return;
	r.chan = (FIELD_GET(MT_RXD1_NORMAL_CH_FREQ, d1) >> 1) + 1; r.wcid = FIELD_GET(MT_RXD2_NORMAL_WLAN_IDX, d2); r.unicast = !!(d1 & MT_RXD1_NORMAL_U2M);
	/* a wrong check value is not the end: for broadcasts from above and management frames the chip may have used the wrong key, and ap.c checks those itself. Other encrypted frames it drops */
	r.decrypted = FIELD_GET(MT_RXD2_NORMAL_SEC_MODE, d2) && !(d2 & (MT_RXD2_NORMAL_CLM | MT_RXD2_NORMAL_CM | MT_RXD2_NORMAL_ICV_ERR | MT_RXD2_NORMAL_TKIP_MIC_ERR));
	if (d2 & (MT_RXD2_NORMAL_ICV_ERR | MT_RXD2_NORMAL_TKIP_MIC_ERR)) rx_icv++;
	w += 4; if (d0 & MT_RXD0_NORMAL_GROUP_4) w += 4;
	if (d0 & MT_RXD0_NORMAL_GROUP_1) { const u8 *p = (const void *)w; r.pn_lo = p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24; r.pn_hi = p[4] | p[5] << 8; w += 4; }
	if (d0 & MT_RXD0_NORMAL_GROUP_2) w += 2;
	if (w + 6 >= e) return;
	int8_t a = FIELD_GET(MT_RXV4_IB_RSSI0, w[3]) + rssi_off[0], c = FIELD_GET(MT_RXV4_IB_RSSI1, w[3]) + rssi_off[1];
	r.rssi = a > c ? a : c; r.ht = FIELD_GET(MT_RXV1_TX_MODE, w[0]) >= 2; r.rate = FIELD_GET(MT_RXV1_TX_RATE, w[0]);
	b = (const u8 *)(w + 6) + (d1 & MT_RXD1_NORMAL_HDR_OFFSET ? 2 : 0);
	u32 len = FIELD_GET(MT_RXD0_LENGTH, d0); const u8 *end = (const u8 *)e - (n & ~3u) + (len < n ? len : n);
	if (end > b + 10) wifi2_rx(b, end - b, &r);
}
static void beacon_poll(void);
void wifi2_poll(void)
{
	static int inside; if (inside) return;  /* a frame being handled may lead back here (password hashing calls idle): the ring must not move under it */
	inside = 1;
	if (nap && !away) beacon_poll();
	for (int q = 1; q >= 0; q--) {
		struct ring *x = &rx[q]; int k = 0;
		for (; k < 16; k++) {
			struct desc *d = (struct desc *)UNC(x->d) + x->i; u32 c = d->ctrl, n = c >> 16 & 0x3fff, cached = accel & AC_RX;
			if (!(c >> 31)) break;
			if (n > BUF) n = BUF;
			u8 *b = x->b + x->i * BUF; if (cached) dc_drop(b, n); else b = UNC(b);
			seen[q]++; wifi2_frames++; if (q) { memcpy(last_rx, b, 12); last_rx[3] = c; }
			if (c & BIT(30)) rx_one(b, n);
			if (cached) dc_drop(b, n);      /* nothing of ours may be written over the next packet */
			d->ctrl = BUF << 16; x->i = (x->i + 1) % x->n;
		}
		if (k) { __asm__ volatile("sync"); wr(x->reg + 8, (x->i + x->n - 1) % x->n); }      /* free buffers, all at once */
	}
	inside = 0;
}

/* ---- send ---- */
#define BCQ MT_TX_HW_QUEUE_BCN
static int room(int q) { struct desc *d = UNC(td[q]); return d[txi[q]].ctrl & d[(txi[q] + 1) % NTX].ctrl & BIT(31); }     /* one stays free: full would look like empty */
u8 *wifi2_room(int q) { return (accel & (AC_ROOM | AC_TX)) == (AC_ROOM | AC_TX) && room(q) ? tb[q][txi[q]] + 32 : 0; }
/* f: whole 802.11 frame. rate: 0 = the client's own table, else MT_TX_RATE value + 0x1000 */
int wifi2_tx(int q, int wcid, const u8 *f, u32 n, u32 rate, u32 flags, const u8 *pn)
{
	u32 hl = (f[0] & 0x0c) == 8 ? 24 + (f[0] & 0x80 ? 2 : 0) + ((f[1] & 3) == 3 ? 6 : 0) : 24, qos = (f[0] & 0x8c) == 0x88, w[8] = { 0 };
	int cached = accel & AC_TX; u8 *b = cached ? tb[q][txi[q]] : UNC(tb[q][txi[q]]);
	if (n > 1696 || !room(q)) { tx_full++; return -1; }
	if ((flags >> 8 & 15) == 4) flags = (flags & ~0xf00u) | UPSLOT << 8;
	w[0] = FIELD_PREP(MT_TXD0_TX_BYTES, n + 32) | FIELD_PREP(MT_TXD0_Q_IDX, q);
	w[1] = MT_TXD1_LONG_FORMAT | FIELD_PREP(MT_TXD1_OWN_MAC, (flags >> 8 & 15) + (q >= BCQ && flags >> 8 & 15 ? 16 : 0)) | FIELD_PREP(MT_TXD1_TID, qos ? f[hl - 2] & 7 : 0) | FIELD_PREP(MT_TXD1_HDR_FORMAT, 2) | FIELD_PREP(MT_TXD1_HDR_INFO, hl / 2) | FIELD_PREP(MT_TXD1_WLAN_IDX, wcid) | (pn ? MT_TXD1_PROTECTED : 0) | (flags & TX_NOACK ? MT_TXD1_NO_ACK : 0);
	w[2] = FIELD_PREP(MT_TXD2_FRAME_TYPE, f[0] >> 2 & 3) | FIELD_PREP(MT_TXD2_SUB_TYPE, f[0] >> 4) | FIELD_PREP(MT_TXD2_MULTICAST, f[4] & 1) | (flags & TX_AGG ? 0 : MT_TXD2_BA_DISABLE);
	w[3] = FIELD_PREP(MT_TXD3_REM_TX_COUNT, q >= BCQ ? 0x1f : flags & TX_AGG ? 16 : 8);
	w[5] = MT_TXD5_SW_POWER_MGMT | (flags & TX_REPORT ? MT_TXD5_TX_STATUS_HOST | FIELD_PREP(MT_TXD5_PID, 10) : 0);
	if (qos) w[3] |= MT_TXD3_SN_VALID | FIELD_PREP(MT_TXD3_SEQ, (f[22] | f[23] << 8) >> 4);
	if (rate) { w[2] |= MT_TXD2_FIX_RATE; w[6] = MT_TXD6_FIXED_BW | FIELD_PREP(MT_TXD6_TX_RATE, rate & 0xfff); }
	if (pn) { w[3] |= MT_TXD3_PN_VALID; w[4] = pn[0] | pn[1] << 8 | pn[2] << 16 | (u32)pn[3] << 24; w[5] |= FIELD_PREP(MT_TXD5_PN_HIGH, pn[4] | pn[5] << 8); }
	memcpy(b, w, 32); if (f != b + 32) memcpy(b + 32, f, n);
	if (cached) dc_out(b, n + 32);
	tx_n[q]++;
	return kick(q, b, n + 32);
}
/* start sending beacons for n networks; n = 0 stops them */
void wifi2_ap(const u8 *const *m, int n, int tu)
{
	static const u8 bc[6] = { 255, 255, 255, 255, 255, 255 };
	nap = 0; clear(MT_ARB_SCR, MT_ARB_SCR_BCNQ_OPMODE_MASK); wr(MT_HW_INT_MASK(3), 0); wr(MT_WF_ARB_BCN_START, 0);
	if (!n) return;
	mac_stop();
	for (int q = 0; q < 4; q++) {
		static const u8 aifs[] = { 7, 3, 1, 1 }, lo[] = { 15, 15, 7, 3 }; static const u16 hi[] = { 1023, 63, 15, 7 }, op[] = { 0, 0, 94, 47 };
		rmw(MT_WMM_TXOP(q), MT_WMM_TXOP_MASK << MT_WMM_TXOP_SHIFT(q), op[q] << MT_WMM_TXOP_SHIFT(q)); rmw(MT_WMM_AIFSN, 15u << MT_WMM_AIFSN_SHIFT(q), aifs[q] << MT_WMM_AIFSN_SHIFT(q));
		rmw(MT_WMM_CWMIN, 255u << MT_WMM_CWMIN_SHIFT(q), lo[q] << MT_WMM_CWMIN_SHIFT(q)); rmw(MT_WMM_CWMAX(q), 0xffffu << MT_WMM_CWMAX_SHIFT(q), hi[q] << MT_WMM_CWMAX_SHIFT(q));
	}
	mac_start();
	for (int i = 0; i < n; i++) {
		const u8 *b = m[i]; u32 lo = b[0] | b[1] << 8 | b[2] << 16 | (u32)b[3] << 24, hi = b[4] | b[5] << 8;
		wr(MT_MAC_ADDR0(i), lo); wr(MT_MAC_ADDR1(i), hi | MT_MAC_ADDR1_VALID); wr(MT_BSSID0(i), lo); wr(MT_BSSID1(i), hi | MT_BSSID1_VALID);
		wt_clear(126 - i); wt_init(126 - i, i, bc);
	}
	nap = n;
	wr(MT_TBTT, FIELD_PREP(MT_TBTT_PERIOD, tu) | MT_TBTT_CAL_ENABLE); wr(MT_TBTT_TIMER_CFG, 0x99);
	field(MT_ARB_SCR, MT_ARB_SCR_BCNQ_OPMODE_MASK, 1); clear(MT_ARB_SCR, MT_ARB_SCR_TBTT_BCN_PRIO); set(MT_ARB_SCR, MT_ARB_SCR_TBTT_BCAST_PRIO);
	wr(MT_PRE_TBTT, 5000 / 64); set(MT_HW_INT_MASK(3), MT_HW_INT3_PRE_TBTT0 | MT_HW_INT3_TBTT0); set(MT_WF_ARB_BCN_START, 1 | ((1u << n) - 1) >> 1 << 16);
	if (n > 1) set(MT_LPON_SBTOR(0), MT_LPON_SBTOR_SUB_BSS_EN); else clear(MT_LPON_SBTOR(0), MT_LPON_SBTOR_SUB_BSS_EN);
}
static void beacon_poll(void)           /* the MAC asks 5 ms ahead */
{
	u32 s = rr(MT_HW_INT_STATUS(3)), any = 0;
	if (!s) return;
	wr(MT_HW_INT_STATUS(3), s);
	if (!(s & MT_HW_INT3_PRE_TBTT0)) return;
	wr(MT_WF_ARB_CAB_FLUSH, GENMASK(30, 16) | 1);
	for (int i = 0; i < nap; i++) {         /* throw out what is left of the last round, then the new beacon */
		u32 v = MT_DMA_FQCR0_BUSY | MT_DMA_FQCR0_MODE | FIELD_PREP(MT_DMA_FQCR0_TARGET_BSS, i ? i | 16 : 0) | FIELD_PREP(MT_DMA_FQCR0_DEST_PORT_ID, 3) | FIELD_PREP(MT_DMA_FQCR0_DEST_QUEUE_ID, 8); const u8 *f; u32 n;
		wr(MT_DMA_FQCR0, v | FIELD_PREP(MT_DMA_FQCR0_TARGET_QID, BCQ)); if (!poll(MT_DMA_FQCR0, MT_DMA_FQCR0_BUSY, 0, 5000)) continue;
		wr(MT_DMA_FQCR0, v | FIELD_PREP(MT_DMA_FQCR0_TARGET_QID, MT_TX_HW_QUEUE_BMC)); if (!poll(MT_DMA_FQCR0, MT_DMA_FQCR0_BUSY, 0, 5000)) continue;
		n = wifi2_beacon(i, &f); wifi2_tx(BCQ, 126 - i, f, n, 0x1000, TX_NOACK | TX_BSS(i), 0);
	}
	for (int i = 0; i < nap; i++) { u32 k = wifi2_afterbeacon(i); any |= k; wr(MT_WF_ARB_CAB_COUNT_B0_REG(i), k << MT_WF_ARB_CAB_COUNT_B0_SHIFT(i)); }
	if (any) wr(MT_WF_ARB_CAB_START, 1 | 7u << 16);
}
void wifi2_client(int w, const u8 *mac, int b)          /* mac 0 = remove */
{
	wt_clear(w); if (!mac) return;
	if (b == 4) b = UPSLOT;
	wt_init(w, b, mac);
	wr(MT_PSE_RTA, FIELD_PREP(MT_PSE_RTA_TAG_ID, w) | FIELD_PREP(MT_PSE_RTA_QUEUE_ID, 1) | MT_PSE_RTA_WRITE | MT_PSE_RTA_BUSY); poll(MT_PSE_RTA, MT_PSE_RTA_BUSY, 0, 5000);
	set(MT_WTBL1_OR, MT_WTBL1_OR_PSM_WRITE); clear(W1(w) + 12, MT_WTBL1_W3_POWER_SAVE); clear(MT_WTBL1_OR, MT_WTBL1_OR_PSM_WRITE);
}
void wifi2_key(int w, int idx, const u8 *k)             /* AES-CCMP */
{
	for (int i = 0; i < 32; i += 4) wr(W3(w) + i, i < 16 ? k[i] | k[i + 1] << 8 | k[i + 2] << 16 | (u32)k[i + 3] << 24 : 0);
	field(W1(w) + 8, MT_WTBL1_W2_KEY_TYPE, 4); field(W1(w), MT_WTBL1_W0_KEY_IDX, idx); set(W1(w), MT_WTBL1_W0_RX_KEY_VALID);
}
void wifi2_rates(int w, const u16 *r)   /* four steps, two tries each */
{
	wt_wait();
	wr(MT_WTBL_RIUCR0, (rr(W2(w) + 36) & (MT_WTBL2_W9_SHORT_GI_20 | MT_WTBL2_W9_SHORT_GI_40)) | FIELD_PREP(MT_WTBL2_W9_CHANGE_BW_RATE, 7));
	wr(MT_WTBL_RIUCR1, FIELD_PREP(MT_WTBL_RIUCR1_RATE0, r[0]) | FIELD_PREP(MT_WTBL_RIUCR1_RATE1, r[0]) | FIELD_PREP(MT_WTBL_RIUCR1_RATE2_LO, r[1]));
	wr(MT_WTBL_RIUCR2, FIELD_PREP(MT_WTBL_RIUCR2_RATE2_HI, r[1] >> 8) | FIELD_PREP(MT_WTBL_RIUCR2_RATE3, r[1]) | FIELD_PREP(MT_WTBL_RIUCR2_RATE4, r[2]) | FIELD_PREP(MT_WTBL_RIUCR2_RATE5_LO, r[2]));
	wr(MT_WTBL_RIUCR3, FIELD_PREP(MT_WTBL_RIUCR3_RATE5_HI, r[2] >> 4) | FIELD_PREP(MT_WTBL_RIUCR3_RATE6, r[3]) | FIELD_PREP(MT_WTBL_RIUCR3_RATE7, r[3]));
	wr(MT_WTBL_UPDATE, FIELD_PREP(MT_WTBL_UPDATE_WLAN_IDX, w) | MT_WTBL_UPDATE_RATE_UPDATE | MT_WTBL_UPDATE_TX_COUNT_CLEAR); wt_wait();
}
void wifi2_station(const u8 *m, const u8 *b)
{
	wr(MT_MAC_ADDR0(UPSLOT), m[0] | m[1] << 8 | m[2] << 16 | (u32)m[3] << 24); wr(MT_MAC_ADDR1(UPSLOT), m[4] | m[5] << 8 | MT_MAC_ADDR1_VALID);
	wr(MT_BSSID0(UPSLOT), b[0] | b[1] << 8 | b[2] << 16 | (u32)b[3] << 24); wr(MT_BSSID1(UPSLOT), b[4] | b[5] << 8 | MT_BSSID1_VALID);
}
void wifi2_away(int on) { away = on; if (!on && nap) beacons_on(); }
uint32_t wifi2_busy(void) { return rr(MT_MIB_STAT_CCA) & MT_MIB_STAT_CCA_MASK; }
void wifi2_power(int half_dbm) { cap2 = half_dbm; }
int wifi2_dbm(void) { int v = tx_limit - 6 < (int)cap2 ? tx_limit - 6 : (int)cap2; return (v + 6) / 2; }
void wifi2_counts(void) { logf_("wifi: %lu beacons, %lu management, %lu data sent, %lu dropped, %lu received, %lu with a wrong check value", (unsigned long)tx_n[BCQ], (unsigned long)tx_n[4], (unsigned long)(tx_n[0] + tx_n[1] + tx_n[2] + tx_n[3]), (unsigned long)tx_full, (unsigned long)seen[0], (unsigned long)rx_icv); }
/* 1 = a queue has not moved for 3 s although frames wait */
int wifi2_stuck(void)
{
	static u32 at[9], pos[9];
	for (int q = 0; q < 9; q++) {
		u32 r = MT_TX_RING_BASE + q * 16, d; if (q == 6 || q == 5) continue;
		d = rr(r + 12); if (d == rr(r + 8) || d != pos[q] || !at[q]) { pos[q] = d; at[q] = now_ms() | 1; continue; }
		if (now_ms() - at[q] > 3000) { logf_("wifi: sending queue %d is stuck at %lu of %lu", q, (unsigned long)d, (unsigned long)rr(r + 8)); dump(); return 1; }
	}
	return 0;
}
/* what an 802.11n client can do; keeps the key */
void wifi2_ht(int w, int factor, int density, int sgi)
{
	if (density < 5) density = 5;
	rmw(W1(w) + 8, ~(MT_WTBL1_W2_KEY_TYPE | MT_WTBL1_W2_ADMISSION_CONTROL), FIELD_PREP(MT_WTBL1_W2_AMPDU_FACTOR, factor) | FIELD_PREP(MT_WTBL1_W2_MPDU_DENSITY, density) | MT_WTBL1_W2_TXS_BAF_REPORT | MT_WTBL1_W2_HT);
	rmw(W2(w) + 36, MT_WTBL2_W9_SHORT_GI_20 | MT_WTBL2_W9_SHORT_GI_40, sgi ? MT_WTBL2_W9_SHORT_GI_20 : 0);
}
void wifi2_ba_rx(const u8 *m, int tid) { wr(MT_BA_CONTROL_0, m[0] | m[1] << 8 | m[2] << 16 | (u32)m[3] << 24); wr(MT_BA_CONTROL_1, m[4] | m[5] << 8 | FIELD_PREP(MT_BA_CONTROL_1_TID, tid) | MT_BA_CONTROL_1_RESET); }
void wifi2_ba_tx(int w, int tid, int size)              /* size 0 = off */
{
	u32 a = W2(w) + 60, m = FIELD_PREP(MT_WTBL2_W15_BA_EN_TIDS, BIT(tid)) | 7u << tid * 3; int i = 7;
	if (!size) { clear(a, m); return; }
	while (i > 0 && size < AGGL(i)) i--;
	rmw(a, m, FIELD_PREP(MT_WTBL2_W15_BA_EN_TIDS, BIT(tid)) | (u32)i << tid * 3);
}
