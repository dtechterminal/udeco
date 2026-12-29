/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What udeco does with the radio. With a cable: an access point. Without: an extender, joined to a network nearby. Not set up yet: a hotspot
 * with the set-up page. Also the list of networks nearby and how busy each channel is. */
#include "hw5_hw.h"
#include "app.h"
#include "net.h"
#include "ap.h"
#include "watch.h"
#include "wifi5.h"
#include "../agent/proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct near near[NNEAR]; int nnear; struct survey survey[2]; struct use use[2]; struct radio wl[2]; int wlan_air, wlan_hotspot;
static uint32_t frames, changed; static int again = 1, up2; uint32_t web_seen;
struct mesh mesh; static int cross;     /* cross: VLANs may pass the uplink */
const uint8_t chans[2][NCHAN + 1] = { { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 }, { 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165 } };
int chan_at(int g, int ch) { for (int i = 0; chans[g][i]; i++) if (chans[g][i] == ch) return i; return -1; }
/* We cannot tell radar, so no access point of ours between 52 and 144. Not everywhere may one be above that either: only where it is known to be allowed */
static int upper_ok(void)
{
	static const uint16_t c[] = { 356, 840, 124, 36, 554, 156, 702, 458, 764, 76, 484, 682, 784, 608, 360, 410, 158, 344, 710 }; char v[8];
	if (cfg_get(app_cfg(), "radio.countrycode", v, sizeof v)) for (unsigned i = 0; i < sizeof c / sizeof *c; i++) if (atoi(v) == c[i]) return 1;
	return 0;
}
static int may_serve(int ch) { return ch <= 48 || (ch >= 149 && ch <= 165); }
int chan_ours(int g, int ch) { char v[8]; if (g || ch < 12) return may_serve(ch); return !cfg_get(app_cfg(), "radio.countrycode", v, sizeof v) || (atoi(v) != 840 && atoi(v) != 124); }       /* 12 and 13: not in North America */

/* ---- networks nearby ---- */
static int security(const uint8_t *p, const uint8_t *e, uint8_t *rsn, int cap)
{
	int s = cap & 0x10 ? SEC_WEP : 0; const uint8_t *x = 0; memset(rsn, 0, 64);
	for (; e - p >= 2 && e - p - 2 >= p[1]; p += 2 + p[1]) {
		if (p[0] == 244) x = p;
		const uint8_t *q = p + 2; int l = p[1], v1 = p[0] == 221 && l >= 6 && !memcmp(q, "\0\x50\xf2\1", 4), n, i;
		if (p[0] != 48 && !v1) continue;
		if (v1) {
			s |= SEC_WPA1; if (l < 12) continue;
			n = q[10] | q[11] << 8; q += 12; l -= 12; if (n > l / 4) continue;
			for (i = 0; i < n; i++, q += 4, l -= 4) s |= q[3] == 4 ? SEC_CCMP1 : q[3] == 2 ? SEC_TKIP1 : 0;
			if (l >= 6 && q[5] == 1) s |= SEC_EAP1;
			continue;
		}
		if (l + 2 <= 54) memcpy(rsn, p, l + 2);
		s &= ~SEC_WEP; s |= SEC_RSN; if (l < 8) { s |= SEC_CCMP; continue; }
		if (q[5] == 2) s |= SEC_GTKIP;
		n = q[6] | q[7] << 8; q += 8; l -= 8; if (n > l / 4) continue;
		for (i = 0; i < n; i++, q += 4, l -= 4) s |= q[3] == 4 ? SEC_CCMP : q[3] == 2 ? SEC_TKIP : q[3] == 8 ? SEC_GCMP : q[3] == 9 ? SEC_GCMP256 : 0;
		if (l < 2) continue;
		n = q[0] | q[1] << 8; q += 2; l -= 2; if (n > l / 4) continue;
		for (i = 0; i < n; i++, q += 4, l -= 4) s |= q[3] == 2 || q[3] == 6 ? SEC_PSK : q[3] == 8 ? SEC_SAE : q[3] == 1 || q[3] == 3 ? SEC_EAP : q[3] == 5 || (q[3] > 10 && q[3] < 14) ? SEC_EAP3 : q[3] == 4 ? SEC_PSKX : q[3] == 9 || q[3] == 24 || q[3] == 25 ? SEC_SAEX : q[3] == 18 ? SEC_OWE : 0;
		if (l >= 2 && q[0] & 0x40) s |= SEC_PMF;
		if (l >= 2 && !(q[0] & 0x80) && s & SEC_SAE) s ^= SEC_SAE | SEC_SAEX;            /* against the rules: WPA3 comes with protected management frames */
		if (l >= 4 && (n = q[2] | q[3] << 8) <= (l - 4) / 16 && l >= 8 + 16 * n && memcmp(q + 4 + 16 * n, "\0\x0f\xac\6", 4)) s |= SEC_ODD;
	}
	if (rsn[0] && x && x[1] <= 6) memcpy(rsn + 2 + rsn[1], x, x[1] + 2);
	if (s & SEC_WPA1) s &= ~SEC_WEP;
	return s;
}
static void heard(int g, const uint8_t *f, uint32_t n, const struct rxinfo *r)
{
	frames++; ap_frame(g, f, n, r);
	if (n < 38 || (f[0] != 0x80 && f[0] != 0x50)) return;
	int i, ch = r->chan, sl = 0, wide = 20, side = 0; const uint8_t *ssid = 0, *e = f + n; struct near *a;
	for (const uint8_t *p = f + 36; e - p >= 2 && e - p - 2 >= p[1]; p += 2 + p[1]) { if (p[0] == 0 && !ssid) { ssid = p + 2; sl = p[1]; } if (p[0] == 3 && p[1] == 1 && !g) ch = p[2];
		if (p[0] == 61 && p[1] >= 2) { if (p[3] & 1 && wide < 40) wide = 40; if (g) ch = p[2]; else if (p[3] & 1) side = p[3] & 2 ? -1 : 1; }
		if (p[0] == 192 && p[1] >= 5 && g && p[2]) wide = p[2] == 2 || (p[4] && abs(p[4] - p[3]) == 8) ? 160 : 80; }
	if (g ? chan_at(1, ch) < 0 : ch < 1 || ch > 14) return;
	for (i = 0; i < nnear && memcmp(near[i].bssid, f + 16, 6); i++) ;
	if (i == nnear) {
		if (nnear < NNEAR) nnear++; else {     /* full: the weakest goes. Not the oldest: while the set-up hotspot is on 2.4 GHz only its channel is heard, and all of 5 GHz would go */
			uint32_t t = now_ms(); i = 0; for (int k = 0; k < NNEAR; k++) { if (t - near[k].seen > 900000) { i = k; break; } if (near[k].rssi < near[i].rssi) i = k; }
			if (t - near[i].seen <= 900000 && near[i].rssi >= r->rssi) return;
		}
		memset(&near[i], 0, sizeof *near); memcpy(near[i].bssid, f + 16, 6); near[i].rssi = r->rssi;
	}
	a = &near[i]; a->rssi = (a->rssi * 3 + r->rssi - 2) / 4; a->ch = ch; a->wide = wide; a->side = side; a->adhoc = f[34] >> 1 & 1; a->seen = now_ms(); a->sec = security(f + 36, e, a->rsn, f[34]);
	if (sl && sl <= 32 && ssid[0]) { for (int k = 0; k < sl; k++) a->ssid[k] = ssid[k] < 32 || ssid[k] == 127 ? '?' : ssid[k]; a->ssid[sl] = 0; }
}
void wifi2_rx(const uint8_t *f, uint32_t n, const struct rxinfo *r) { heard(0, f, n, r); }
void wifi5_rx(const uint8_t *f, uint32_t n, const struct rxinfo *r) { heard(1, f, n, r); }

/* ---- listening on all channels, one at a time; between them back to the own channel when somebody depends on it ---- */
static struct scan { int i, off, ask, asked, home, bad; uint32_t at, from, tx, rx; uint8_t util[NCHAN]; } sc[2];       /* i: place in chans, -1 = not begun; home: on our own channel; bad: a channel could not be measured; ask: also call the networks we want by name, hidden ones answer only to that */
static int hidden_done;                 /* a round with those calls has been finished: one bit for each radio */
static int hidden_all(void) { int m = 1 | band[1].on << 1; return (hidden_done & m) == m; }
static int in_use(int g) { if (uplink.st && uplink.g == g) return 1; for (int i = 0; i < NSTA; i++) if (sta[i].used && band_of(sta[i].bss) == g) return 1; return 0; }
static void scan_one(int g, int kind) { struct scan *c = &sc[g]; if (survey[g].on) { if (kind > 1) survey[g].on = kind; return; } survey[g].on = kind; c->i = -1; c->off = c->bad = 0; c->at = now_ms(); c->ask = !up2 || (wlan_air && !(uplink.st == UP_ON && uplink.wds)); }
void wlan_scan(int g, int kind) { for (int i = 0; i < 2; i++) if (band[i].on && (g < 0 || g == i)) scan_one(i, kind); }
int wlan_scanning(void) { return survey[0].on || survey[1].on; }
int near_mid(const struct near *a) { int c = a->ch, w = a->wide / 5, b = c < 149 ? 36 : 149; return w < 8 ? c : c < 15 ? c + 2 * a->side : b + (c - b) / w * w + w / 2 - 2; }
static int chan_loud(int g, int ch)     /* strongest network that reaches into this channel, else the noise. Beacons go out on 20 MHz; the rest of a wide network gets its share of the power */
{
	static const uint8_t less[5] = { 0, 6, 3, 1, 0 }; int m = use[g].on ? use[g].noise : -95; for (int i = 0; i < nnear; i++) if (now_ms() - near[i].seen < 60000) {
		const struct near *a = &near[i]; int c = near_mid(a), w = a->wide / 10, lo = c - w > ch - 2 ? c - w : ch - 2, hi = c + w < ch + 2 ? c + w : ch + 2, v = a->rssi;
		if ((a->ch > 14) != g || hi <= lo || !memcmp(a->bssid + 1, my_mac + 1, 5)) continue;
		if (a->ch != ch) v -= less[hi - lo] + (w < 4 ? 0 : w < 8 ? 3 : w < 16 ? 6 : 9);
		if (v > m) m = v; }
	return m;
}
static void call_out(int g);
int wlan_elsewhere(void) { return sc[0].off || sc[1].off; }
static void scan_tick(int g)
{
	struct scan *s = &sc[g]; struct survey *v = &survey[g]; const struct drv *d = &drv[g]; uint32_t t = now_ms(), other = 0;
	if (v->on && s->off && s->ask && s->asked < 2 && t - s->from > (s->asked ? 70u : 15u)) { s->asked++; call_out(g); }
	if (!v->on || (int32_t)(t - s->at) < 0) return;
	int last = !chans[g][s->i + 1];
	if (s->off) {
		uint32_t us = (t - s->from) * 1000, b = d->busy(), tx, rx; s->off = 0;
		if (s->home) { if (g) wifi5_air(&tx, &rx, &other); else { tx = air_tx[0] - s->tx; rx = air_rx[0] - s->rx; } if (b < tx + rx + other) b = tx + rx + other; b = tx + rx < b ? b - tx - rx : 0; }     /* what we and our clients send moves with us: it says nothing about the channel */
		if (s->i >= 0) s->util[s->i] = us ? b >= us ? 100 : b * 100ull / us : 0;
		if (!s->home && (last || in_use(g))) { if (band[g].chan) d->channel(band[g].chan, band[g].width); ap_away(g, 0); s->at = now_ms() + 300; if (!last) return; }
	}
	if (last) {
		if (!s->bad || !v->have) { memcpy(v->util, s->util, NCHAN); for (int c = 0; chans[g][c]; c++) v->loud[c] = chan_loud(g, chans[g][c]); v->at = t; v->have = !s->bad; }
		v->bad = s->bad; v->on = 0; v->done++; v->end = t | 1; hidden_done |= s->ask << g; logf_("wifi: %lu frames heard, %d networks nearby%s", (unsigned long)frames, nnear, g ? " after 5 GHz" : ""); return;
	}
	int ch = chans[g][++s->i]; s->asked = 0; s->home = ch == band[g].chan && in_use(g);
	if (s->home) { s->from = t; s->off = 1; d->busy(); if (g) wifi5_air(&s->tx, &s->rx, &other); else { s->tx = air_tx[0]; s->rx = air_rx[0]; } s->at = t + 500; return; }       /* costs nobody anything, so a longer look */
	ap_away(g, 1); if (d->channel(ch, 20)) { logf_("wifi: channel %d failed", ch); if (chan_ours(g, ch)) s->bad = 1; }
	d->busy(); s->from = now_ms(); s->off = 1; s->at = s->from + (v->done ? 130 : 250);
}
/* how busy our own channel is; the counters clear themselves and are shared with the scan, so a scan starts this afresh */
static void use_tick(int g)
{
	static struct { uint32_t from, tx, rx; uint8_t run, chan; } w[2]; uint32_t t = now_ms(), us, b, tx, rx, other = 0; struct use *u = &use[g];
	if (!band[g].on || !band[g].chan) { u->on = w[g].run = 0; return; }
	if (survey[g].on || band[g].away || w[g].chan != band[g].chan) { w[g].run = 0; w[g].chan = band[g].chan; if (survey[g].on || band[g].away) return; }
	if (w[g].run && t - w[g].from < 5000) return;
	b = drv[g].busy(); if (g) wifi5_air(&tx, &rx, &other); else { tx = air_tx[0] - w[0].tx; rx = air_rx[0] - w[0].rx; w[0].tx = air_tx[0]; w[0].rx = air_rx[0]; }       /* 2.4 GHz counts only busy time: ours is worked out from what was sent */
	us = t - w[g].from; int whole = w[g].run && us < 16000; w[g].run = 1; w[g].from = t; if (!whole) return;       /* the counters hold 16 s */
	if (b < tx + rx + other) b = tx + rx + other;            /* on 80 MHz the busy time leaves out much of what was heard from others */
	us *= 10; b = (b + us / 2) / us; tx = (tx + us / 2) / us; rx = (rx + us / 2) / us; if (b > 100) b = 100; if (tx > b) tx = b; if (tx + rx > b) rx = b - tx;
	u->total = b; u->tx = tx; u->rx = rx; int n = g ? wifi5_noise() : 0; u->noise = n < -60 && n > -110 ? n : -95; u->on = 1;
}
static int quiet_channel(int g)
{
	static const uint8_t c[3] = { 1, 6, 11 }; int best = 1, low = 1 << 30;
	if (g) {        /* a block of 80 MHz */
		best = 36; if (upper_ok()) { int w[2] = { 0, 0 }; for (int i = 0; i < nnear; i++) if (near[i].ch > 14 && may_serve(near[i].ch) && near[i].rssi > -92) w[near[i].ch > 48] += 1 << (near[i].rssi + 92) / 6; if (w[1] < w[0]) best = 149; }
		return best;
	}
	for (int k = 0; k < 3; k++) { int w = 0; for (int i = 0; i < nnear; i++) { int d = near[i].ch - c[k]; if (d < 0) d = -d; if (d < 4 && near[i].rssi > -92) w += (1 << (near[i].rssi + 92) / 6) * (4 - d); } if (w < low) { low = w; best = c[k]; } }
	return best;
}

/* ---- which networks to serve ---- */
static const char *const presets[] = { "auto", "high", "medium", "low", "custom" };
#ifdef BENCH                            /* powered by the programmer: little current, so little sending power */
#define SOCKET(on) board_socket(on)
#define SLOW(on) board_slow(on)
#define POWER 4
#define START 8000
#ifndef FIVE
#define FIVE 0                          /* 5 GHz only by key: it draws the most */
#endif
#else
#define SOCKET(on) (void)0
#define SLOW(on) (void)0
#define POWER 40
#define START 3000
#ifndef FIVE
#define FIVE 1
#endif
#endif
static struct { struct apnet n[NBSS]; int cnt, chan, width, autoch; struct radio r; } site[2], now_[2];      /* the controller's networks; what is on the air */
static struct apnet own_[2]; static uint32_t mwait = 120000;            /* mesh and web page; pause between looks for the mesh while on an ordinary network, longer each time it did not work */
static int16_t vwait[2 * NBSS]; static int nvwait;                          /* VLANs not yet seen over the mesh */
static void look_again(void) { hidden_done = sc[0].ask = sc[1].ask = 0; }           /* a round under way does not count */
__attribute__((weak)) void board_box(const char *p) { (void)p; } __attribute__((weak)) void board_box_open(void) { } __attribute__((weak)) uint32_t board_spent(void) { return 0; } __attribute__((weak)) void board_load_log(void) { }     /* PC builds */
void wlan_changed(void) { again = 1; changed = now_ms(); }
/* Networks we would join: the mesh first, then the one from the web page, then the controller's own. 0 = nothing at this place */
#define NWANT (2 + 2 * NBSS)
static const struct apnet *want(int i)
{
	int g = (i - 2) / NBSS, k = (i - 2) % NBSS; const struct apnet *n = i < 2 ? &own_[i] : &site[g].n[k];
	return *n->ssid && (i < 2 || (k < site[g].cnt && *n->psk && !n->vid)) ? n : 0;
}
/* Sending power. The presets on this radio's range as a U6 Pro has them: auto and high the most, low 5 dBm, medium half way, custom the controller's number */
static struct { uint8_t mode, dbm; int cap; } txp[2] = { { 0, 0, POWER }, { 0, 0, POWER } };
static void power_read(int g, const char *cfg)
{
	char k[32], v[32]; txp[g].mode = txp[g].dbm = 0;
	for (int n = 1; n <= 4; n++) {
		snprintf(k, sizeof k, "radio.%d.ieee_mode", n); if (!cfg_get(cfg, k, v, sizeof v) || strstr(v, "6e") || !!strstr(v, "ng") == g) continue;
		snprintf(k, sizeof k, "radio.%d.txpower", n); int d = cfg_get(cfg, k, v, sizeof v) ? atoi(v) : 0; txp[g].dbm = d < 0 ? 0 : d > 40 ? 40 : d;
		snprintf(k, sizeof k, "radio.%d.txpower_mode", n); if (!cfg_get(cfg, k, v, sizeof v)) txp[g].mode = d > 0 ? 4 : 0; else for (int i = 0; i < 5; i++) if (!strcmp(v, presets[i])) txp[g].mode = i;
		if (txp[g].mode == 4 && !txp[g].dbm) txp[g].mode = 0;
		return;
	}
}
static int power_top(int g, int ch) { int m; if (g) { m = wifi5_dbm_max(ch); return m > POWER / 2 ? POWER / 2 : m; } drv[0].power(POWER); m = drv[0].dbm(); drv[0].power(txp[0].cap); return m; }
static int power_set(int g, int ch)     /* 1 = changed: counts from the next time the channel is set */
{
	int top = power_top(g, ch), low = top < 5 ? top : 5, w = txp[g].mode < 2 ? top : txp[g].mode == 2 ? (low + top) / 2 : txp[g].mode == 3 ? low : txp[g].dbm, cap;
	if (w < low) w = low;
	cap = w >= top ? POWER : g ? 2 * w : 2 * w - 6;         /* 5 GHz counts both antennas together, 2.4 GHz each */
	if (cap == txp[g].cap) return 0;
	txp[g].cap = cap; drv[g].power(cap); logf_("wifi: sending power of %s GHz: %s, %d dBm", g ? "5" : "2.4", presets[txp[g].mode], w < top ? w : top); return 1;
}
static void retune(int g) { ap_away(g, 1); drv[g].channel(band[g].chan, band[g].width); ap_away(g, 0); }
const char *wlan_power(int g, int *top) { *top = band[g].on && band[g].chan ? power_top(g, band[g].chan) : 0; return presets[txp[g].mode]; }
static void site_nets(void)
{
	static char text[4096]; struct sb o = { text, 0, sizeof text, 0 }; const char *cfg = app_cfg(); char was[33]; int novlan = wlan_air && !cross;
	strcpy(was, mesh.ssid); if (!mesh_conf(cfg, &o, &mesh)) memset(&mesh, 0, sizeof mesh);
	memset(text, 0, sizeof text); o.n = o.over = 0; memset(own_, 0, sizeof own_); nvwait = 0;
	strcpy(own_[0].ssid, mesh.ssid); strcpy(own_[0].psk, mesh.psk); own_[0].wds = 1; strcpy(own_[1].ssid, web.ssid); strcpy(own_[1].psk, web.psk);
	if (*mesh.ssid && strcmp(was, mesh.ssid)) { look_again(); mwait = 120000; logf_("wifi: the site has a mesh network"); if (up2 && wlan_air && uplink.st == UP_ON && !uplink.wds) wlan_scan(-1, 1); }
	memset(site, 0, sizeof site);
	for (int g = 0; g < 2; g++) if (band[g].on) {
		power_read(g, cfg); struct radio *r = &site[g].r; o.n = o.over = 0; if (*cfg) hostapd_conf(cfg, g, 0, novlan, g ? "rai0" : "ra0", my_mac, &o, r);
		for (int i = 0; i < r->nvap; i++) {
			struct vap *v = &r->v[i]; struct apnet *a = &site[g].n[site[g].cnt];
			if (cross && v->vlan && !net_vlan_ok(v->vlan)) { int k = 0; while (k < nvwait && vwait[k] != v->vlan) k++; if (k == nvwait) vwait[nvwait++] = v->vlan; continue; }
			if (!g && wlan_air && site[g].cnt == 3) { logf_("wifi: \"%s\" left out: an extender serves three networks on 2.4 GHz", v->ssid); continue; }
			strcpy(a->ssid, v->ssid); strcpy(a->psk, v->psk); a->hide = v->hide; a->isolate = v->isolate; a->vid = v->vlan; a->sae = v->sae; a->pmf = v->pmf; a->rekey = v->rekey; r->v[site[g].cnt++] = *v;
		}
		r->nvap = site[g].cnt; site[g].chan = r->channel; site[g].width = g ? r->width : 20; site[g].autoch = r->autoch;
		if (r->skipped) logf_("wifi: %d networks left out%s (guest%s or a security type not supported here): %s", r->skipped, g ? " on 5 GHz" : "", novlan ? ", VLAN" : "", r->why);
	}
	memset(text, 0, sizeof text);
}
const char *wlan_net(int b) { return b < UP ? wl[b / NBSS].v[b % NBSS].dev : ""; }
static void serve(int g, const struct apnet *a, int n, int chan, int width, const struct radio *r)
{
	if (!band[g].on) return;
	if (!n) { chan = band[g].chan; width = band[g].width; } else if (!chan) chan = now_[g].cnt && band[g].chan && may_serve(band[g].chan) ? band[g].chan : quiet_channel(g);
	if (n && g && !may_serve(chan)) { static int said; if (said != chan) { said = chan; logf_("wifi: channel %d belongs to radar: no networks of ours on 5 GHz while the network above is there", chan); } serve(g, 0, 0, 0, 0, 0); return; }
	if (chan == 165) width = 20;
	if (now_[g].cnt == n && (!n || (now_[g].chan == chan && now_[g].width == width && !memcmp(now_[g].n, a, n * sizeof *a)))) { if (n && r) { wl[g] = *r; w_renamed(); } if (chan && (n || (uplink.st == UP_ON && uplink.g == g)) && power_set(g, chan)) retune(g); return; }      /* the controller may have renumbered them */
	int louder = n && power_set(g, chan) && band[g].chan == chan && band[g].width == width;
	memset(&now_[g], 0, sizeof *now_); if (n) memcpy(now_[g].n, a, n * sizeof *a); now_[g].cnt = n; now_[g].chan = chan; now_[g].width = width;
	if (r) wl[g] = *r; else { memset(&wl[g], 0, sizeof *wl); for (int i = 0; i < n; i++) { snprintf(wl[g].v[i].dev, sizeof wl[g].v[i].dev, "ath%d", g * NBSS + i); strcpy(wl[g].v[i].ssid, a[i].ssid); } wl[g].nvap = n; }
	if (!g) wlan_hotspot = n && a[0].vid < 0;
	ap_start(g, a, n, chan, width); if (louder) retune(g);
	if (n) stage(ST_SERVE); else logf_("wifi: no networks to serve%s", g ? " on 5 GHz" : "");
	for (int i = 0; i < n; i++) logf_("wifi: \"%s\" on channel %d, %s%s", a[i].ssid, chan, !*a[i].psk ? "open" : a[i].sae == 2 ? "WPA3" : a[i].sae ? "WPA2/WPA3" : "WPA2", a[i].vid < 0 ? ", for setting up" : "");
}
static void serve_ours(int g, int chan, int width)      /* the controller's networks, else what was chosen on the web page. chan 0 = our choice */
{
	if (*app_cfg()) { serve(g, site[g].n, site[g].cnt, chan ? chan : site[g].autoch ? 0 : site[g].chan, chan ? width : site[g].width, &site[g].r); return; }
	struct apnet a; memset(&a, 0, sizeof a); strcpy(a.ssid, *web.ap_ssid ? web.ap_ssid : web.ssid); strcpy(a.psk, *web.ap_ssid ? web.ap_psk : web.psk); a.sae = a.pmf = *a.psk && strlen(a.psk) < 64; serve(g, &a, !!*a.ssid, chan, chan ? width : drv[g].width, 0);
}
static void serve_none(void) { serve(0, 0, 0, 0, 0, 0); serve(1, 0, 0, 0, 0, 0); }
static void serve_hotspot(void) { struct apnet a; memset(&a, 0, sizeof a); snprintf(a.ssid, sizeof a.ssid, "RE200-Setup-%02X%02X", my_mac[4], my_mac[5]); a.isolate = 1; a.vid = -1; serve(1, 0, 0, 0, 0, 0); serve(0, &a, 1, 0, 20, 0); }

/* ---- extender role: join a network ---- */
static const char *trouble; static uint32_t lost, next; static int joining; static char with[98];       /* with: name and password from the web page at the last look */
static const struct apnet *target(const struct near *a) { const struct apnet *n; for (int i = 0; i < NWANT; i++) if ((n = want(i)) && !strcmp(a->ssid, n->ssid)) return n; return 0; }
/* The controller may name one or two parents. Their networks share the middle four bytes of the device's address. 0 = not allowed */
static int parent_rank(const uint8_t *b)
{
	int any = 0; for (int i = 0; i < 2; i++) { const uint8_t *p = mesh.parent[i]; if (!(p[0] | p[1] | p[2] | p[3] | p[4] | p[5])) continue; any = 1; if (!memcmp(p + 1, b + 1, 4)) return 3 - i; }
	return !any;
}
/* how much we want this one: a usable mesh link, an ordinary network, a very weak mesh link */
static int worth(const struct near *a) { int s = a->rssi; return a->ch < 15 ? s : s >= -70 ? s + 60 : s >= -78 ? s : s - 20; }           /* among equals: 5 GHz when it is strong enough, as it is several times faster; near its end 2.4 GHz is better */
static int rank(const struct near *a, const struct apnet *n) { int r; return !n->wds ? 2 : !(r = parent_rank(a->bssid)) ? 0 : a->rssi < -85 ? 1 : 2 + r; }
static const char *cannot(const struct near *a, const struct apnet *n)
{
	if (!*n->psk) return a->sec ? "it has a password now" : 0;
	int sae = a->sec & SEC_SAE && strlen(n->psk) < 64;
	if (!(a->sec & SEC_PSK) && !sae) return a->sec & SEC_SAE ? "it is WPA3 only, which needs the password itself" : "it does not offer WPA2 or WPA3 with a password";
	if (a->sec & SEC_ODD && (sae || a->sec & SEC_PMF)) return "it protects its management frames in a way that is not supported";
	return !(a->sec & SEC_CCMP) ? "it offers only the old TKIP encryption; set the router to WPA2 with AES" : 0;         /* TKIP for its broadcasts alone is fine */
}
/* After a restart the parent may still hold our old connection and refuse the first try. An ordinary network would then keep us for minutes, so the mesh gets two more tries first */
static int mtries; static uint32_t patient;
static int have_target(void) { for (int i = 0; i < NWANT; i++) if (want(i)) return 1; return 0; }
static int still_wanted(void)           /* what we are joined to, after the settings changed */
{
	const struct apnet *n, *c = &bss[UP].n;
	for (int i = 0; i < NWANT; i++) if ((n = want(i)) && n->wds == c->wds && !strcmp(n->ssid, c->ssid) && !strcmp(n->psk, c->psk)) return !n->wds || parent_rank(uplink.bssid);
	return 0;
}
/* Probe requests only where sending uninvited is allowed everywhere, or where an access point has just been heard */
static void call_out(int g)
{
	const struct apnet *n; int ch = chans[g][sc[g].i], ok = ch <= 11 || (ch >= 36 && ch <= 48) || (ch >= 149 && upper_ok()), i, k;
	for (i = 0; i < nnear && !ok; i++) ok = near[i].ch == ch && now_ms() - near[i].seen < 5000;
	for (i = 0; i < NWANT && ok; i++) if ((n = want(i))) { for (k = 0; k < i && !(want(k) && !strcmp(want(k)->ssid, n->ssid)); k++) ; if (k == i) up_probe(g, n->ssid); }
}
static int own(const uint8_t *m) { return !memcmp(m + 1, my_mac + 1, 5); }
static int join_best(void)
{
	struct near *b = 0, c0; uint32_t t = now_ms(); const struct apnet *n; int best = 0; trouble = "network not found nearby";
	for (struct near *a = near; a < near + nnear; a++) {
		if (t - a->seen > 60000 || own(a->bssid) || !(n = target(a)) || (a->ch > 14 && !band[1].on)) continue;
		const char *c = cannot(a, n); if (c) { trouble = c; continue; }
		if (!n->wds && patient && (int32_t)(patient - t) > 0) { trouble = 0; continue; }
		int k = rank(a, n); if (!k) { trouble = "the mesh parent chosen in UniFi is not nearby"; continue; }
		if (a->bad && a->bad - t <= 60000) { if (!strcmp(trouble, "network not found nearby")) trouble = "waiting before the next try"; continue; }
		if (k > best || (k == best && worth(a) > worth(b))) { b = a; best = k; }
	}
	if (*mesh.ssid && best < 3 && !hidden_all()) { trouble = 0; return 0; }         /* the mesh is hidden: look for it properly first */
	if (!b) return 0;
	c0 = *b; b = &c0;                       /* the list changes while the keys are worked out */
	trouble = 0; n = target(b); logf_("wifi: joining \"%s\", %02x:%02x:%02x:%02x:%02x:%02x channel %d, %d dBm", b->ssid, b->bssid[0], b->bssid[1], b->bssid[2], b->bssid[3], b->bssid[4], b->bssid[5], b->ch, b->rssi);
	struct apnet x = *n; serve_none(); { int g = b->ch > 14; if (power_set(g, b->ch) && band[g].chan == b->ch) drv[g].channel(b->ch, band[g].width); }
	up_join(&x, b->bssid, b->ch, b->ch < 15 ? 20 : b->wide > 80 ? 80 : b->wide, b->rsn[0] ? b->rsn : 0); joining = 1; return 1;
}
static int mesh_near(void)              /* worth leaving an ordinary network for */
{
	for (struct near *a = near; a < near + nnear; a++) { const struct apnet *n = now_ms() - a->seen > 60000 ? 0 : target(a); if (n && n->wds && !own(a->bssid) && parent_rank(a->bssid) && a->rssi > -80 && !cannot(a, n) && !(a->bad && a->bad - now_ms() <= 60000)) return 1; }
	return 0;
}
/* While joined: is there something better on the other band? 1 = a strong 5 GHz access point of what we are joined to over 2.4 GHz, or 2.4 GHz is there and 5 GHz hardly gets through */
static int other_band(void)
{
	const struct near *me = 0; int g = uplink.g; if (!band[1].on) return 0;
	for (struct near *a = near; a < near + nnear; a++) if (!memcmp(a->bssid, uplink.bssid, 6)) me = a;
	for (struct near *a = near; a < near + nnear; a++) {
		uint32_t age = now_ms() - a->seen; const struct apnet *n = (a->ch > 14) == g || own(a->bssid) ? 0 : target(a);
		if (!n || n->wds != uplink.wds || cannot(a, n) || (a->bad && a->bad - now_ms() <= 60000) || (n->wds && (!rank(a, n) || (me && rank(a, n) < rank(me, n))))) continue;
		if (g ? age < 900000 && a->rssi > -78 : age < 60000 && a->rssi >= -65) return 1;
	}
	return 0;
}
unsigned wlan_lamps(void)
{
	unsigned m = 0; static int good;
	for (int g = 0; g < 2; g++) if (band[g].on && (band[g].n || (uplink.st == UP_ON && uplink.g == g))) m |= g ? LAMP_5G : LAMP_2G;
	if (!wlan_air || uplink.st != UP_ON) return m;
	if (up->rssi >= -68) good = 1; else if (up->rssi < -72) good = 0;       /* between them as it was, or the lamp would flicker */
	return m | (good ? LAMP_GOOD : LAMP_WEAK);
}
const char *wlan_state(void)
{
	if (!up2) return "radio starting"; if (!wlan_air) return "connected by cable";
	return uplink.st == UP_ON ? uplink.wds ? "connected over the UniFi mesh" : "connected" : uplink.st ? "connecting" : !have_target() ? "not set up" : trouble ? trouble : "searching";
}
/* Networks on a VLAN wait until something of that VLAN has come over the mesh: a parent that does not pass it would leave their clients
 * without a connection. 1 = give it a moment before the others start, since a change of networks throws everybody out */
static int vlans_wait(uint32_t t)
{
	static uint32_t at, who; uint32_t age = t - uplink.since;
	if (age < 60000 ? t - at > 5000 || (age < 5000 && t - at > 1000) : t - at > 60000) { at = t; for (int i = 0; i < nvwait; i++) net_vlan_ask(vwait[i]); }
	if (age > 6000 && (!who || t - who > 60000) && !app_parent()) { who = t; net_ask_parents(); }
	int got = 0; for (int i = 0; i < nvwait; i++) got += net_vlan_ok(vwait[i]);
	if (age < 4000 && got < nvwait) return 1;
	if (got) { logf_("wifi: %d of %d waiting VLANs come over the mesh", got, nvwait); site_nets(); }
	return 0;
}
static void plan(void)
{
	static int cable = -1, raw; static uint32_t since; uint32_t t = now_ms(); int l = !!link_up(), air;
	if (cable < 0) cable = raw = l;
	if (l != raw) { raw = l; since = t; if (wlan_air) net_role(1, app_mode()); }           /* another device, or no longer a loop */
	if (t - since >= 2000) cable = raw;
	air = app_mode() || !cable;
	static int role = -1; if (air != role || (again && (int32_t)(t - changed) > 1500)) {              /* later: the page or the controller still waits for our answer */
		if (air != role) {
			logf_("role: %s", air ? "extender, home network over Wi-Fi" : "access point, home network over the cable"); role = wlan_air = air;
			if (uplink.st) up_leave("changing role");
			serve_none();           /* the first network has another address in the other role */
			joining = 0; lost = t; next = t; look_again();
		}
		again = 0; net_role(air, app_mode()); site_nets(); next = lost = t; web_seen = 0; uplink.bad_password = 0; for (int i = 0; i < nnear; i++) near[i].bad = 0;
		char w[sizeof with] = ""; memcpy(w, web.ssid, 33); memcpy(w + 33, web.psk, 65); if (memcmp(w, with, sizeof w)) { if (uplink.st && !uplink.wds) up_leave("another network was chosen"); memcpy(with, w, sizeof w); joining = 0; }
		if (uplink.st && !still_wanted()) { up_leave("its settings changed"); joining = 0; look_again(); }
	}
	if (again) return;                      /* new settings are known, but whoever sent them still waits for our answer over the old network */
	static int sd; int fresh = sd != survey[0].done + survey[1].done; sd = survey[0].done + survey[1].done;
	int x = air && uplink.st == UP_ON && uplink.wds; if (x != cross) {
		static uint8_t last[6]; cross = x; if (x && memcmp(last, uplink.bssid, 6)) { memcpy(last, uplink.bssid, 6); net_vlan_reset(); }
		if (!x) look_again();                /* lost: look again for all parents before taking an ordinary network */
		site_nets();
	}
	if (!air) { if (*app_cfg() || *web.ap_ssid || *web.ssid) { serve_ours(0, 0, 0); serve_ours(1, 0, 0); } else serve_hotspot(); return; }
	if (uplink.st == UP_ON) {
		static int news; news |= fresh; fresh = news && !wlan_scanning(); if (fresh) news = 0;        /* never away from a network in the middle of a scan: the 5 GHz chip stopped for good when its link was taken down while it was on another channel */
		joining = 0; lost = next = t; if (fresh && *mesh.ssid && !uplink.wds && mesh_near()) { up_leave("a mesh access point is in reach"); if (mwait < 3600000) mwait *= 2; return; }
		static uint32_t moved, mv = 600000, weak;       /* changing over costs some seconds: rarely, and more rarely each time */
		if (fresh && !uplink.g && t - moved > mv && other_band()) { moved = t; if (mv < 14400000) mv *= 2; up_leave("the same network is strong on 5 GHz"); return; }
		if (!uplink.g || up->rssi >= -80) weak = t;
		if (t - weak > 20000 && other_band()) {
			weak = t; for (int i = 0; i < nnear; i++) if (near[i].ch > 14) near[i].bad = (t + 59000) | 1;
			up_leave("5 GHz is too weak here"); return;
		}
		if (uplink.wds) { mtries = 0; mwait = 120000; if (vlans_wait(t)) return; }
		serve_ours(uplink.g, band[uplink.g].chan, band[uplink.g].width); serve_ours(!uplink.g, 0, 0); return;
	}
	if (uplink.st) return;
	if (joining) {                          /* that did not work */
		joining = 0; for (int i = 0; i < nnear; i++) if (!memcmp(near[i].bssid, uplink.bssid, 6)) near[i].bad = (t + (uplink.bad_password ? 60000 : 8000)) | 1;
		trouble = uplink.why; next = t + 1000; patient = 0;
		if (uplink.wds && !uplink.bad_password && mtries < 2) { mtries++; patient = (t + 6000) | 1; for (int i = 0; i < nnear; i++) if (!memcmp(near[i].bssid, uplink.bssid, 6)) near[i].bad = (t + 1000) | 1; next = t + 1500; }
	} else if (fresh && (int32_t)(next - t) > 0) next = t;
	/* somebody is busy with the page: do not pull the hotspot away. A phone that merely sits on it must not keep us from the router */
	int busy = wlan_hotspot && web_seen && t - web_seen < 180000 && t - next < 600000;
	if (have_target() && (int32_t)(t - next) >= 0 && !wlan_scanning() && !busy) {
		if (join_best()) return;
		next = t + 15000; static uint32_t sa; if (!hidden_all() || t - sa > 14000) { sa = t; wlan_scan(-1, 1); }
	}
	/* nobody is helped by networks that lead nowhere */
	if (!have_target() || uplink.bad_password || t - lost > 45000) serve_hotspot(); else serve_none();
}
/* ---- the 5 GHz radio: everything goes on without it ---- */
static const char *five_why = "not started yet"; static int five_no, five_level, five_ask, five_new, five_used, five_wait; static uint32_t five_at;       /* wait: 1 = started or first used at five_at, not yet proven, 2 = proven, not yet for an hour */
#define PROVEN 60000u
const char *wlan_five(void) { return band[1].on ? "" : five_why; }
void wlan_five_no(const char *why) { five_no = 1; five_why = why; }
void wlan_down(void) { wifi5_off(); }           /* before a restart */
void wlan_five_key(int l) { five_ask = l + 1; }
static void five_off(const char *why)
{
	if (!band[1].on) return;
	if (uplink.st && uplink.g == 1) up_leave(why);
	if (sc[1].off) ap_away(1, 0);
	serve(1, 0, 0, 0, 0, 0); memset(&survey[1], 0, sizeof *survey); memset(&sc[1], 0, sizeof *sc); hidden_done &= 1;
	for (int i = nnear; i-- > 0;) if (near[i].ch > 14) near[i] = near[--nnear];
	memset(&band[1], 0, sizeof *band); five_why = why; five_wait = 0;
}
/* When the current this radio draws makes the supply give way, the unit restarts. So the start is noted in flash first: the next run finds the note
 * without its end and leaves the radio off. The end is only noted when the loader counts this start as good too, or a unit that dies in between
 * would end in the recovery loader (record.c) */
static int five_ran;                    /* it has been started in this run */
static void five_start(int level)
{
	static char t[60]; int r; five_off("starting"); five_level = level;
	if (stage(ST_RADIO5)) { five_why = "its start cannot be noted in flash"; logf_("wifi5: left off: %s", five_why); return; }
	logf_("wifi5: starting the 5 GHz radio, level %d", level); drv[1].power(txp[1].cap = POWER); five_ran = 1; r = drv[1].init(calibration(), level);
	if (r == HW5_STALE) { stage(ST_RADIO5_OFF); five_why = "this radio needs a fresh start: pull the unit out of the socket for ten seconds"; return; }
	if (r) { stage(ST_RADIO5_OFF); snprintf(t, sizeof t, r > 0 ? "stopped at level %d, as asked" : "it does not start (%d)", r > 0 ? level : r); five_why = t; logf_("wifi5: %s; 2.4 GHz goes on without it", t); return; }
	memset(&band[1], 0, sizeof *band); band[1].on = 1; five_at = now_ms(); five_wait = 1; five_used = 0; five_new = 1; logf_("wifi5: radio is up");
}
/* Started a second time in the same run, this radio brings the PCIe link up and loses it again, or our processor stands still at it until the
 * watchdog comes (both seen on the unit). After a restart of everything it has always worked. So that is the way back, but not more often than every five minutes */
static uint32_t five_soon;
static void five_again(uint32_t t) { wifi5_off(); five_off("starting again"); five_soon = (t < 300000 ? 300000 : t) | 1; }
static void five_tick(uint32_t t)
{
	static uint32_t ck;
	if (five_ask) {         /* 1, 2, 3, off */
		int l = five_ask > 1 ? five_ask - 1 : five_level < 3 ? five_level + 1 : 0; five_ask = 0;
		if (l) five_start(l); else { five_level = 0; five_off("switched off by key"); wifi5_off(); stage(ST_RADIO5_OFF); logf_("wifi5: off"); }
		t = now_ms();
	}
	if (five_soon) { if ((int32_t)(t - five_soon) < 0 || (wlan_hotspot && web_seen && t - web_seen < 180000)) return; five_soon = 0; app_restart("the 5 GHz radio needs a new start"); return; }
	if (!band[1].on) {      /* nobody should have to pull the plug: after a start that ended in a restart it is tried again in half an hour (3 minutes while there is no way home, that may only be on this band). A start that ends in a restart is noted as always */
		static uint32_t off; static int tried; int alone = wlan_air && uplink.st != UP_ON; uint32_t wait = five_no || tried || five_ran ? alone && !tried && !five_ran ? 180000 : 1800000 : 300000;
		if (!FIVE || (!five_no && !five_level)) return;
		if (!off) { off = t | 1; return; }
		if ((int32_t)(t - off) < (int32_t)wait) return;       /* off may be 1 ms ahead */
		off = 0; tried = 1;
		if (five_ran) { if (alone && !(web_seen && t - web_seen < 180000)) app_restart("5 GHz did not start and there is no way home"); return; }          /* only the first start of a run */
		five_no = 0; logf_("wifi5: trying again"); five_start(3); return;
	}
	if (five_new) { five_new = 0; again = 1; look_again(); wlan_scan(1, 1); }
#ifdef KICK5
	{ static uint32_t up_at; static int done; if (uplink.st != UP_ON || uplink.g != 1) up_at = t; else if (!done && t - up_at > 100000) { done = 1; logf_("test: 5 GHz started again on purpose"); five_again(t); return; } }
#endif
	int use = now_[1].cnt || (uplink.st == UP_ON && uplink.g == 1); if (use && !five_used) { five_used = 1; if (five_wait != 1) stage(ST_RADIO5); five_wait = 1; five_at = t; }        /* the first beacons and traffic draw the most: noted again */
	if (five_wait == 1 && app_good() && t - five_at > PROVEN) { five_wait = 2; stage(ST_RADIO5_UP); }
	if (five_wait == 2 && t - five_at > 3600000) { five_wait = 0; stage(ST_RADIO5_LONG); }
	if (t - ck < 1000) return;
	ck = t; if (!drv[1].stuck()) return;
	logf_("wifi5: the radio stopped working, starting it again"); five_again(t);        /* off first: every command to a dead chip waits for seconds, and 2.4 GHz with it */
}
#ifndef SCAN_EVERY
#define SCAN_EVERY 600000
#endif
#ifndef PARK
#define PARK 0
#endif
int wlan_parked = PARK;                        /* BENCH: key P before the radio starts: no radio until the key again */
static int heavy(uint32_t t)            /* more than 64 KB a second over the last ten seconds */
{
	static uint32_t at; static uint64_t was; static int on; if (t - at < 10000) return on;
	uint64_t n = 0; for (int b = 0; b <= UP; b++) n += tally[b].rxb + tally[b].txb;
	on = (n - was) / ((t - at) / 1000) > 65536; was = n; at = t; return on;
}
void wlan_tick(void)
{
	static int st; static uint32_t cnt, ck, bg; uint32_t t = now_ms();
#ifdef BENCH
	if (st == 0 && wlan_parked) { static int said; if (!said) { said = 1; wifi5_off(); board_lowpower(); logf_("wifi: parked, both radios off"); } return; }
#endif
	if (st == 0 && t > START) {
		wifi5_off();            /* in reset until its turn */
#ifdef BENCH
		if (five_ask) {         /* key pressed before the start: the programmer cannot feed both radios */
			int l = five_ask > 1 ? five_ask - 1 : 1; five_ask = 0; logf_("wifi: the 5 GHz radio alone, 2.4 GHz stays off"); board_lowpower(); SOCKET(0); five_start(l); five_new = 0; st = 1; site_nets(); if (band[1].on) wlan_scan(1, 1); return;
		}
#endif
		logf_("wifi: starting the 2.4 GHz radio"); st = 9; stage(ST_RADIO); board_lowpower(); SOCKET(0);
		SLOW(1); int bad = drv[0].init(calibration(), 0); SLOW(0);
		if (!bad) {
			st = 1; band[0].on = 1; band[0].width = 20; drv[0].power(POWER); stage(ST_RADIO_UP); logf_("wifi: radio is up");
			if (five_no) logf_("wifi5: 5 GHz stays off: %s", five_why); else if (FIVE) { five_start(3); five_new = 0; } else five_why = "off, serial key 5 three times switches it on";
			site_nets(); wlan_scan(-1, 1);
		} else SOCKET(1);
	}
	if (st == 1) { scan_tick(0); scan_tick(1); if (!wlan_scanning()) { SOCKET(1); st = 2; up2 = 1; cnt = bg = now_ms(); ck = cnt + (START > 5000 ? 4000 : 0); } return; }          /* the socket was off for the scan: let the cable be seen again */
	if (st == 9 && t > 600000) { st = 10; app_restart("the radio does not start"); }        /* without a cable nobody could reach us */
	if (st != 2) return;
	if (!uplink.st || uplink.st == UP_ON) { scan_tick(0); scan_tick(1); } use_tick(0); use_tick(1); if (wlan_elsewhere()) return;
	five_tick(t); t = now_ms(); if ((int32_t)(t - ck) > 250) { ck = t; if (band[0].on && drv[0].stuck()) app_restart("the radio stopped sending"); plan(); }
	if (t - cnt > 60000) { cnt = t; for (int g = 0; g < 2; g++) if (band[g].n) drv[g].counts(); board_load_log(); }
	/* keeps the list of networks nearby fresh: a full round every ten minutes, every half hour while clients move data (the controller forgets a network after an hour) */
	if (uplink.st != UP_AUTH && uplink.st != UP_ASSOC && uplink.st != UP_KEYS && t - bg > (*mesh.ssid && wlan_air && uplink.st == UP_ON && !uplink.wds ? mwait : heavy(t) ? 3 * SCAN_EVERY : SCAN_EVERY)) { bg = t; wlan_scan(-1, 1); }
}
int wlan_up(void) { return up2; }
