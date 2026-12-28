/* SPDX-License-Identifier: GPL-2.0-or-later */
/* The two radio drivers behind one set of calls, so that ap.c and wlan.c do not care which band they work on. */
#include "ap.h"
#include "wifi5.h"
#include "hw5_hw.h"
#include <string.h>
typedef uint8_t u8; typedef uint32_t u32;
struct band band[NBAND];

__attribute__((weak)) u8 *wifi2_room(int q) { (void)q; return 0; }     /* test programs: every frame is copied */
static int init2(const u8 *cal, int level) { (void)level; return wifi2_init(cal); }
static int chan2(int ch, int width) { (void)width; return wifi2_channel(ch); }
static void ht2(int w, const u8 *h, const u8 *v) { (void)v; if (h) wifi2_ht(w, h[2] & 3, h[2] >> 2 & 7, h[0] >> 5 & 1); }
static u32 caps2(u8 h[26], u8 v[12]) { (void)v; memset(h, 0, 26); h[0] = 0x2c; h[1] = 1; h[2] = 0x17; h[3] = h[4] = 255; h[15] = 1; return 0; }         /* 20 MHz, two streams */
static void bar2(int w, const u8 *m, int tid, int ssn, int n) { (void)w; (void)ssn; if (n) wifi2_ba_rx(m, tid); }
static void bat2(int w, int tid, int ssn, int n) { (void)ssn; wifi2_ba_tx(w, tid, n); }
static void sta2(const u8 *m, const u8 *b) { if (m) wifi2_station(m, b); }

static int init5(const u8 *cal, int level) { hw5_level = level; return wifi5_init(cal ? cal + 0x800 : 0); }
static int chan5(int ch, int width) { return wifi5_channel(ch, width, 0); }
static u8 *room5(int q) { (void)q; return 0; }
static void bar5(int w, const u8 *m, int tid, int ssn, int n) { (void)m; wifi5_ba_rx(w, tid, ssn, n); }

const struct drv drv[NBAND] = {
	{ init2, chan2, wifi2_tx, wifi2_room, wifi2_ap, wifi2_client, wifi2_key, wifi2_rates, ht2, caps2, bar2, bat2, sta2, wifi2_away, wifi2_power, wifi2_counts, wifi2_stuck, wifi2_dbm, wifi2_busy, 0x1000, 0x1002, 0, 20 },
	{ init5, chan5, wifi5_tx, room5, wifi5_ap, wifi5_client, wifi5_key, wifi5_rates, wifi5_ht, wifi5_caps, bar5, wifi5_ba_tx, wifi5_station, wifi5_away, wifi5_power, wifi5_counts, wifi5_stuck, wifi5_dbm, wifi5_busy, W5_LOWEST, W5_LOWEST, 1, 80 },
};
