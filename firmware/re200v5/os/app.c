/* SPDX-License-Identifier: GPL-2.0-or-later */
/* udeco for the RE200 v5 as one program without an operating system: state, UniFi report and commands. Shown to the controller as a UAP-AC-Lite.
 * When the 5 GHz radio does not run, it is reported without networks. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "app.h"
#include "net.h"
#include "ssh.h"
#include "ap.h"
#include "watch.h"
#include "../agent/proto.h"
#include "../agent/button.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BIG   (160 * 1024)
#define VERSION "6.8.2.15592"
#define WIFI_CAPS (1u << 0 | 1u << 4 | 1u << 7 | 1u << 11 | 1u << 17)       /* 4: RF scan, 17: WPA3 */
static struct state {
	char key[33], cfgv[40], url[128], ver[32], blocked[1024];
	int gcm, adopted, always, led; char model[8];   /* always: extender role even with a cable. model: fixed by the controller at adoption */
	char cfg[6700];                 /* filtered system_cfg. With this size everything together always fits the store, see tests/robust.c */
} st;
struct webconf web; int app_mode(void) { return st.always; }
static char pending[40], macs[18], saved[8192];
static int locating, fails, asked_restart, to_recovery; static const char *restart_why;
static int64_t boot_ms, clock_off; static uint32_t busy_ms, cpu, la[3];     /* in 1/100000 of the processor: the last 30 seconds, and the load average over 1, 5 and 15 minutes */

int64_t ms(void) { static uint32_t last; static int64_t hi; uint32_t t = now_ms(); hi += (uint32_t)(t - last); last = t; return hi; }
static long long clock_s(void) { return clock_off + ms() / 1000; }
static void set_clock(long long t) { clock_off = t - ms() / 1000; }
static char logs[16384]; static int logn, logout;       /* NUL-terminated lines */
const char *app_log(int *n) { *n = logn; return logs; }
void logf_(const char *f, ...)          /* never put a key, passphrase or settings text in here */
{
	char b[340]; va_list a; int n = snprintf(b, sizeof b, "<14>re200v5 udeco: [%lld] ", (long long)(ms() / 1000));
	va_start(a, f); vsnprintf(b + n, sizeof b - n - 1, f, a); va_end(a);
	n = strlen(b); console(b + 4); console("\n"); if (*f != 'b' || strncmp(f, "before", 6)) { board_box(b + 22); board_box("\n"); }
	if (logn + n + 1 > (int)sizeof logs) { int k = sizeof logs / 4; while (k < logn && logs[k - 1]) k++; memmove(logs, logs + k, logn - k); logn -= k; if (logout > k) logout -= k; else logout = 0; }
	memcpy(logs + logn, b, n + 1); logn += n + 1;
}
/* lines also go out as syslog broadcasts, the early ones as soon as there is an address; called from the main loop */
static void log_flush(void) { static uint32_t at; for (int k = 0; lease.ok && logout < logn && k < 4 && now_ms() - at > 5; k++) { int n = strlen(logs + logout); udp_broadcast(514, logs + logout, n); logout += n + 1; at = now_ms(); } }
#define LOG logf_
static int ip4(const char *s, uint8_t a[4]) { for (int i = 0; i < 4; i++) { char *e; if (*s < '0' || *s > '9') return -1; unsigned long v = strtoul(s, &e, 10); if (v > 255 || *e != (i < 3 ? '.' : 0)) return -1; a[i] = v; s = e + 1; } return 0; }
static void ips(const uint8_t *a, char *o) { if (a[0]) sprintf(o, "%d.%d.%d.%d", a[0], a[1], a[2], a[3]); else *o = 0; }
#define MODE_NAME (st.always ? "always extender" : "automatic")
static void hexs(char *o, const char *s) { while (*s) o += sprintf(o, "%02x", (uint8_t)*s++); *o = 0; }
static void unhex(const char *k, char *o, size_t cap) { char v[140]; o[0] = 0; if (cfg_get(saved, k, v, sizeof v) && !(strlen(v) & 1) && strlen(v) / 2 < cap && !hex2bin(v, (uint8_t *)o, strlen(v) / 2)) o[strlen(v) / 2] = 0; else o[0] = 0; }

/* ---- saved state: two copies in the data area, the newer good one counts ---- */
static uint32_t crc(const void *p, size_t n) { const uint8_t *b = p; uint32_t c = ~0u; while (n--) { c ^= *b++; for (int i = 0; i < 8; i++) c = c >> 1 ^ (0xedb88320 & -(c & 1)); } return ~c; }
struct hdr { uint32_t magic, seq, len, crc; };
#define MAGIC 0x31645355
#define HALF (DATA_SIZE / 2)
static uint32_t seq; static int half;
static int load_text(char *b, size_t cap)
{
	static char t[HALF]; struct hdr h; int ok = 0;
	for (int i = 0; i < 2; i++) {
		if (data_read(i * HALF, &h, sizeof h) || h.magic != MAGIC || h.len >= cap || h.len > HALF - sizeof h) continue;
		if (data_read(i * HALF + sizeof h, t, h.len) || crc(t, h.len) != h.crc) continue;
		if (ok && (int32_t)(h.seq - seq) <= 0) continue;
		memcpy(b, t, h.len); b[h.len] = 0; seq = h.seq; half = i; ok = 1;
	}
	return ok ? 0 : -1;
}
static int save_text(const char *b, size_t n)
{
	static char t[HALF]; int to = !half; uint32_t at = to * HALF; struct hdr h = { MAGIC, seq + 1, n, crc(b, n) }, g;
	if (n > HALF - sizeof h) return -1;
	for (uint32_t o = 0; o < sizeof h + n; o += 4096) if (data_erase(at + o)) return -1;
	/* header last: a power cut before that leaves this copy invalid and the old one in use */
	if (data_prog(at + sizeof h, b, n) || data_prog(at, &h, sizeof h) || data_read(at, &g, sizeof g) || memcmp(&g, &h, sizeof h) || data_read(at + sizeof h, t, n) || memcmp(t, b, n)) return -1;
	seq++; half = to; return 0;
}
static int save(void)
{
	static char b[sizeof saved]; char h[4][132], bl[700], *w = bl; for (const char *p = st.blocked; *p && w < bl + sizeof bl - 1; p++) if (*p != ':' && *p != ' ') *w++ = *p;
	*w = 0; hexs(h[0], web.ssid); hexs(h[1], web.psk); hexs(h[2], web.ap_ssid); hexs(h[3], web.ap_psk); struct sb s = { b, 0, sizeof b, 0 };
	sb_f(&s, "kept=1\nkey=%s\ngcm=%d\nadopted=%d\nalways=%d\nled=%d\nmodel=%s\nw1=%s\nw2=%s\nw3=%s\nw4=%s\nadm=%s\ncfgv=%s\nurl=%s\nver=%s\nblocked=%s\n%s", st.key, st.gcm, st.adopted, st.always, st.led, st.model, h[0], h[1], h[2], h[3], web.adm, st.cfgv, st.url, st.ver, bl, st.cfg);
	if (s.over) { LOG("settings too big to save"); return -1; }
	if (!strcmp(b, saved)) return 0;
	if (save_text(b, s.n)) { LOG("saving the settings FAILED: they last until the next restart"); return -1; }
	strcpy(saved, b); return 0;
}
static void defaults(void) { memset(&st, 0, sizeof st); strcpy(st.key, DEFAULT_KEY); strcpy(st.cfgv, "0"); strcpy(st.ver, VERSION); st.led = 1; }
/* pathmon.*: what to probe and how often. The same again changes nothing: the averages go on */
static int path_num(const char *k, int d, int lo, int hi) { char v[16]; int n = cfg_get(st.cfg, k, v, sizeof v) && *v >= '0' && *v <= '9' && strlen(v) < 8 ? atoi(v) : d; return n < lo ? lo : n > hi ? hi : n; }
static void path_read(void)
{
	struct path n; char k[32], v[32]; memset(&n, 0, sizeof n); int on = cfg_get(st.cfg, "pathmon.status", v, sizeof v) && !strcmp(v, "enabled");
	n.every = path_num("pathmon.interval", 5, 1, 60); n.timeout = path_num("pathmon.timeout", 1000, 100, 60000); n.ema = path_num("pathmon.ema_samples", 60, 1, 100000); n.size = path_num("pathmon.size", 56, 0, 1472);
	if (n.timeout > n.every * 1000u) n.timeout = n.every * 1000u;
	for (int i = 1; on && i <= 2 * NPATH && n.n < NPATH; i++) {
		struct probe *p = &n.t[n.n]; int twice = 0; memset(p, 0, sizeof *p); snprintf(k, sizeof k, "pathmon.target.%d.type", i); if (!cfg_get(st.cfg, k, v, sizeof v)) continue;
		p->type = !strcmp(v, "gateway") ? PATH_GATEWAY : !strcmp(v, "uplink") ? PATH_UPLINK : !strcmp(v, "host") ? PATH_HOST : 0; snprintf(k, sizeof k, "pathmon.target.%d.addr", i);
		if (!p->type || (p->type == PATH_HOST && (!cfg_get(st.cfg, k, v, sizeof v) || ip4(v, p->ip) || !p->ip[0]))) continue;      /* names and IPv6 are not probed */
		for (int j = 0; j < n.n; j++) twice |= n.t[j].type == p->type && !memcmp(n.t[j].ip, p->ip, 4);
		if (!twice) n.n++;
	}
	if (n.n < NPATH) memset(&n.t[n.n], 0, sizeof *n.t);
	int same = n.n == path.n && n.every == path.every && n.timeout == path.timeout && n.ema == path.ema && n.size == path.size;
	for (int i = 0; same && i < n.n; i++) same = n.t[i].type == path.t[i].type && (n.t[i].type != PATH_HOST || !memcmp(n.t[i].ip, path.t[i].ip, 4));
	if (!same) path = n;
}
static void load(void)
{
	char v[16]; defaults();
	if (load_text(saved, sizeof saved)) { saved[0] = 0; LOG("no saved settings: starting fresh"); return; }
	uint8_t k[16];
	if (!cfg_get(saved, "key", st.key, sizeof st.key) || hex2bin(st.key, k, 16)) { defaults(); return; }
#define N(f) st.f = cfg_get(saved, #f, v, sizeof v) ? atoi(v) : st.f
	N(gcm); N(adopted); N(always); N(led); if (!cfg_get(saved, "model", st.model, sizeof st.model)) strcpy(st.model, "U7LT");
	unhex("w1", web.ssid, sizeof web.ssid); unhex("w2", web.psk, sizeof web.psk); unhex("w3", web.ap_ssid, sizeof web.ap_ssid); unhex("w4", web.ap_psk, sizeof web.ap_psk); if (!cfg_get(saved, "adm", web.adm, sizeof web.adm)) web.adm[0] = 0;
	cfg_get(saved, "cfgv", st.cfgv, sizeof st.cfgv); cfg_get(saved, "url", st.url, sizeof st.url); cfg_get(saved, "ver", st.ver, sizeof st.ver); 
	char bl[sizeof st.blocked]; if (cfg_get(saved, "blocked", bl, sizeof bl)) { if (strchr(bl, ':')) strcpy(st.blocked, bl); else { char *o = st.blocked; for (const char *q = bl; strlen(q) >= 12 && o + 19 < st.blocked + sizeof st.blocked; q += 12) o += sprintf(o, "%s%.2s:%.2s:%.2s:%.2s:%.2s:%.2s", o == st.blocked ? "" : " ", q, q + 2, q + 4, q + 6, q + 8, q + 10); } }
#ifndef BENCH
	if (!strncmp(st.url, "http://169.254.", 15)) { defaults(); LOG("settings from the test bench dropped"); return; }
#endif
	const char *p = strstr(saved, "\nblocked="); p = p ? strchr(p + 1, '\n') : NULL;
	if (p) { struct sb s = { st.cfg, 0, sizeof st.cfg, 0 }; cfg_filter(p + 1, &s); if (s.over) { st.cfg[0] = 0; strcpy(st.cfgv, "0"); } if (strstr(st.cfg, "mac_acl.status=enabled") && !strstr(st.cfg, "mac_acl.policy=")) strcpy(st.cfgv, "0"); /* stored by a build that dropped the policy */ }         /* half a line could be half a password: rather ask the controller again */
	if (!cfg_get(saved, "kept", v, sizeof v)) strcpy(st.cfgv, "0");           /* by one that dropped sending power and path monitoring */
	path_read();
}

/* The restart happens in the main loop, once the controller has its answer. */
static void restart(const char *why) { asked_restart = 1; restart_why = why; }
void app_restart(const char *why) { if (!asked_restart) restart(why); }
static int url_ok(const char *u, char ip[16], int *port, const char **path)     /* http://<ipv4>[:port]/path only */
{
	unsigned p = 80; uint8_t a[4]; size_t n;
	if (strncmp(u, "http://", 7) || (n = strspn(u + 7, "0123456789.")) > 15 || !n) return 0;
	memcpy(ip, u + 7, n); ip[n] = 0; if (ip4(ip, a)) return 0;
	u += 7 + n;
	if (*u == ':') { char *e; if (u[1] < '0' || u[1] > '9') return 0; p = strtoul(u + 1, &e, 10); u = e; if (!p || p > 65535) return 0; }
	if (*u != '/') return 0;
	for (const char *q = u; *q; q++) if (*q <= 32 || *q > 126 || *q == '"' || *q == '\\') return 0;
	if (port) *port = p;
	if (path) *path = u;
	return 1;
}

const char *app_cfg(void) { return st.adopted ? st.cfg : ""; }
int ap_blocked(const uint8_t *m) { char s[18]; sprintf(s, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]); return strcasestr(st.blocked, s) != 0; }

/* ---- report ---- */
static const char *model(void); static int quick5; static int noise_of(int g);
/* for each band. gone: old table dropped by a manual scan; end: last round looked at; ask, w: channel widths of the next table and of this one (1, 2, 4 = 20, 40, 80 MHz), 0 = all.
 * state: 1 = the controller waits for a scan, 2 = it is over, 3 = the report under way has its table, 4 = that was answered, the event is due, 5 = the event is under way, sent so many times */
static struct { int gone, state, tries; uint32_t end; uint8_t ask, w; } ev[2];
static uint8_t seen[48][6]; static int nseen;           /* devices heard on the home network: to tell which one the access point above is */
void app_heard(const uint8_t *m) { static int o; if (m[0] & 3) return; for (int i = 0; i < nseen; i++) if (!memcmp(seen[i], m, 6)) return; if (nseen < 48) memcpy(seen[nseen++], m, 6); else { memcpy(seen[o], m, 6); o = (o + 1) % 48; } }
static uint8_t above[6];                /* the device above us, remembered: the list forgets */
static const uint8_t *device_of(const uint8_t *b) { for (int i = 0; i < nseen; i++) if (!memcmp(seen[i] + 1, b + 1, 4)) return seen[i]; return 0; }
static const uint8_t *parent_of(const uint8_t *b)
{
	const uint8_t *d = device_of(b); if (d) memcpy(above, d, 6);
	if ((above[0] | above[1] | above[2]) && !memcmp(above + 1, b + 1, 4)) return above;
	for (int i = 0; i < 2 && uplink.wds; i++) if (!memcmp(mesh.parent[i] + 1, b + 1, 4)) return mesh.parent[i];         /* named by the controller itself */
	return 0;
}
int app_parent(void) { return !!parent_of(uplink.bssid); }
static const char *sec_name(uint32_t s)        /* the controller knows these words by their beginning */
{
	static char b[80]; int old = s & SEC_WPA1 && !(s & SEC_RSN), p = s & (SEC_PSK | SEC_PSKX), a = s & (SEC_SAE | SEC_SAEX), e = s & SEC_EAP || (old && s & SEC_EAP1);
	if (!(s & ~(SEC_WEP | SEC_PMF | SEC_ODD))) return s & SEC_WEP ? "WEP" : "Open";
	if (s & SEC_OWE && !p && !a) return "Open (OWE)";
	const char *n = p && a ? "WPA2+WPA3-Personal" : a ? "WPA3-Personal" : p ? "WPA2-Personal" : e && s & SEC_EAP3 ? "WPA2-Enterprise+WPA3-Enterprise" : s & SEC_EAP3 ? "WPA3-Enterprise" : e ? old ? "WPA-Enterprise" : "WPA2-Enterprise" : old ? "WPA-Personal" : "WPA2-Personal";
	const char *c[4]; int k = 0; if (s & (SEC_TKIP | SEC_GTKIP | SEC_TKIP1)) c[k++] = "TKIP"; if (s & (SEC_CCMP | SEC_CCMP1)) c[k++] = "AES/CCMP"; if (s & SEC_GCMP) c[k++] = "AES/GCMP"; if (s & SEC_GCMP256) c[k++] = "AES/GCMP-256";
	int m = sprintf(b, "%s", n); for (int i = 0; i < k; i++) m += sprintf(b + m, "%s%s", i ? "/" : " (", c[i]); if (k) strcpy(b + m, ")");
	return b;
}
#define MACF "%02x:%02x:%02x:%02x:%02x:%02x"
#define MACA(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]
static int mhz(int ch) { return ch > 14 ? 5000 + 5 * ch : ch == 14 ? 2484 : 2407 + 5 * ch; }
/* Another access point of this site: its networks share the middle four bytes of its address. Several senders can fit (its ports have addresses too), then the one with an IP address is it. 0 = none, or not clear */
static const uint8_t *sibling(const uint8_t *b)
{
	const uint8_t *one = 0, *ip = 0; int n = 0, k = 0; uint8_t a[4];
	for (int i = 0; i < nseen; i++) if (!memcmp(seen[i] + 1, b + 1, 4) && memcmp(seen[i], b, 6)) { one = seen[i]; n++; if (arp_ip(one, a)) { ip = one; k++; } }
	if (n) return n == 1 ? one : k == 1 ? ip : 0;
	if ((above[0] | above[1] | above[2]) && !memcmp(above + 1, b + 1, 4)) return above;
	for (int i = 0; i < 2; i++) { const uint8_t *p = mesh.parent[i]; if ((p[0] | p[1] | p[2]) && !memcmp(p + 1, b + 1, 4)) return p; }
	return 0;
}
static int site_name(const char *n)     /* one of the controller's own networks, on the air here or not */
{
	int l = strlen(n); if (!l) return 0;
	for (const char *p = app_cfg(); (p = strstr(p, ".ssid=")); ) { p += 6; if ((int)strcspn(p, "\r\n") == l && !memcmp(p, n, l)) return 1; }
	return 0;
}
/* one row of the spectrum table: the block of this width that starts at ch. Its busiest part limits it. 0 = no such block, or not all of it is for us: the controller might pick it */
static int block(int g, int ch, int wide, int *util, int *loud)
{
	int w = wide / 20; *util = 0; *loud = -128; if (w > 1 && (!g || (ch - (ch < 149 ? 36 : 149)) % (4 * w))) return 0;
	for (int i = 0; i < w; i++) { int k = chan_at(g, ch + 4 * i); if (k < 0 || !chan_ours(g, ch + 4 * i)) return 0; if (survey[g].util[k] > *util) *util = survey[g].util[k]; if (survey[g].loud[k] > *loud) *loud = survey[g].loud[k]; }
	return 1;
}
static int widths(int g) { return !g ? 1 : ev[g].w ? ev[g].w : 7; }      /* 2.4 GHz: this radio has 20 MHz only */
static int quick_now(void) { return survey[0].on == 3 || survey[1].on == 3 || quick5; }
static void neighbours(struct sb *s, int g)
{
	uint32_t t = now_ms(); int n = 0, u, l, noise = noise_of(g); struct survey *v = &survey[g]; sb_f(s, ",\"scan_table\":[");
	for (struct near *a = near; a < near + nnear; a++) {
		if (t - a->seen > 60000 || !memcmp(a->bssid + 1, my_mac + 1, 5) || (a->ch > 14) != g) continue;
		const uint8_t *d = sibling(a->bssid); const char *is = d ? "true" : "false"; unsigned long age = (t - a->seen) / 100;
		if (!d && site_name(a->ssid)) continue;         /* one of ours that we do not know: the controller would raise the alarm about a rogue */
		sb_f(s, "%s{\"bssid\":\"" MACF "\",\"essid\":", n++ ? "," : "", MACA(a->bssid)); sb_js(s, a->ssid);
		sb_f(s, ",\"channel\":%d,\"bw\":%d,\"freq\":%d,\"center_freq\":%d,\"rssi\":%d,\"signal\":%d,\"noise\":%d,\"security\":\"%s\",\"age\":%lu,\"rssi_age\":%lu,\"band\":\"%s\",\"is_adhoc\":%s,\"ap_name\":\"\",\"is_ubnt\":%s,\"is_unifi\":%s", a->ch, a->wide, mhz(a->ch), mhz(near_mid(a)), a->rssi > noise ? a->rssi - noise : 0, a->rssi, noise, sec_name(a->sec), age / 10, age, g ? "na" : "ng", a->adhoc ? "true" : "false", is, is);
		if (d) sb_f(s, ",\"serialno\":\"" MACF "\"", MACA(d));
		sb_f(s, "}");
	}
	if (v->end && v->end != ev[g].end) {            /* a round is over */
		ev[g].end = v->end; if (!v->bad) { ev[g].gone = 0; if (ev[g].state == 1) { ev[g].state = 2; ev[g].w = ev[g].ask; } } else if (ev[g].state == 1) ev[g].state = 0;
	}
	sb_f(s, "],\"spectrum_scanning_abnormal\":%s", v->bad || (ev[g].state == 1 && !v->on) ? "true" : "false");       /* failed, or the radio was started again meanwhile */
	if (!v->have || ev[g].gone) return;
	if (ev[g].state == 2 && !quick_now()) ev[g].state = 3;  /* a table that comes while a quick scan runs is not taken */
	sb_f(s, ",\"spectrum_table_time\":%lu,\"spectrum_table\":[", (unsigned long)(t - v->at) / 1000); n = 0;
	/* a real access point sends the last four as they are here: it has no figures for them either */
	for (int w = 1; w < 5; w *= 2) for (int c = 0; widths(g) & w && chans[g][c]; c++) if (block(g, chans[g][c], 20 * w, &u, &l)) sb_f(s, "%s{\"channel\":%d,\"width\":%d,\"center_freq\":%d,\"total_samples\":0,\"interference\":%d,\"utilization\":%d,\"perf_index\":0,\"interference_type\":[],\"other_bss_count\":0}", n++ ? "," : "", chans[g][c], 20 * w, mhz(chans[g][c] + 2 * w - 2), l, u);
	sb_f(s, "]");
}
/* the event that makes the controller store the table: with the row of our own channel, as wide as we use it, else the first one */
static int event_row(int g, int *wide, int *util, int *loud)
{
	int c = band[g].chan, b = c < 149 ? 36 : 149;
	for (int w = 4; c && w; w /= 2) if (widths(g) & w && (w == 1 || 20 * w <= band[g].width)) { int f = w == 1 ? c : b + (c - b) / (4 * w) * 4 * w; *wide = 20 * w; if (block(g, f, 20 * w, util, loud)) return f; }
	for (int w = 1; w < 5; w *= 2) for (int i = 0; widths(g) & w && chans[g][i]; i++) { *wide = 20 * w; if (block(g, chans[g][i], 20 * w, util, loud)) return chans[g][i]; }
	return 0;
}
static int noise_of(int g) { return use[g].on ? use[g].noise : -95; }
static int snr(int rssi, int g) { int v = rssi - noise_of(g); return v > 0 ? v : 0; }          /* what UniFi calls rssi */
static void uplink_row(struct sb *s, int first)
{
	const uint8_t *m = bss[UP].mac, *p = up->mac, *d = parent_of(p); int g = uplink.g, ch = band[g].chan; const char *bn = g ? "na" : "ng"; int on = uplink.st == UP_ON; uint32_t t = now_ms();
	sb_f(s, "%s{\"name\":\"ath9\",\"radio_name\":\"wifi%d\",\"radio\":\"%s\",\"usage\":\"uplink\",\"is_guest\":false,\"is_wds\":%s,\"is_mesh_v3\":%s,\"up\":%s,\"state\":\"%s\",\"bssid\":\"" MACF "\",\"channel\":%d,\"tx_power\":%d,\"essid\":", first ? "" : ",", g, bn, uplink.wds ? "true" : "false", uplink.wds && mesh.v3 ? "true" : "false", on ? "true" : "false", on ? "RUN" : "INIT", MACA(m), ch, drv[g].dbm());
	sb_js(s, bss[UP].n.ssid); if (!on) { sb_f(s, ",\"num_sta\":0,\"sta_table\":[]}"); return; }
	const struct cnt *w = &tally[UP]; char x[700]; snprintf(x, sizeof x, "\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_packets\":%lu,\"tx_packets\":%lu,\"tx_retries\":%lu,\"wifi_tx_attempts\":%lu,\"wifi_tx_dropped\":%lu,\"chwidth\":%d,\"signal\":%d,\"noise\":%d,\"rssi\":%d,\"tx_rate\":%d,\"rx_rate\":%d,\"uptime\":%lu", (unsigned long long)w->rxb, (unsigned long long)w->txb, (unsigned long)w->rxp, (unsigned long)w->txp, (unsigned long)w->retries, (unsigned long)(w->txp + w->retries), (unsigned long)w->fail, up->bw, up->rssi, noise_of(g), snr(up->rssi, g), up->txrate, up->rxrate, (unsigned long)(t - uplink.since) / 1000);
	sb_f(s, ",\"ap_mac\":\"" MACF "\",\"num_sta\":1,%s,\"sta_table\":[{\"mac\":\"" MACF "\",\"ap_mac\":\"" MACF "\",\"bssid\":\"" MACF "\",\"essid\":", MACA(p), x, MACA(p), MACA(p), MACA(m)); sb_js(s, bss[UP].n.ssid);
	if (d) sb_f(s, ",\"serialno\":\"" MACF "\"", MACA(d));
	sb_f(s, ",%s,\"idletime\":%lu,\"channel\":%d,\"radio\":\"%s\",\"is_11ac\":%s,\"is_11n\":%s,\"authorized\":true,\"state\":15}]}", x, (unsigned long)(t - uplink.heard) / 1000, ch, bn, up->vht ? "true" : "false", up->ht ? "true" : "false");
}

extern struct radio wl[2];              /* the networks on the air as the controller calls them */
static void counters(struct sb *s)        /* of the cable. Frames the switch had no room for on the way in are not counted anywhere: left out */
{
	sb_f(s, ",\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_packets\":%lu,\"tx_packets\":%lu,\"rx_errors\":%lu,\"tx_errors\":%lu,\"tx_dropped\":%lu,\"rx_multicast\":%lu", (unsigned long long)nst.rxb, (unsigned long long)nst.txb, (unsigned long)nst.rxp, (unsigned long)nst.txp, (unsigned long)nst.rxe, (unsigned long)nst.txe, (unsigned long)nst.txd, (unsigned long)nst.rxm);
}
static void lldp_rows(struct sb *s)
{
	static const char *const kind[] = { "unknown", "chassis", "ifalias", "port", "mac", "ip", "ifname", "local" }; int n = 0; sb_f(s, ",\"lldp_table\":[");
	for (int i = 0; i < NLLDP; i++) {
		const struct lldp *l = lldp_at(i); if (!l) continue;
		sb_f(s, "%s{\"chassis_id\":", n++ ? "," : ""); sb_js(s, l->chassis); sb_f(s, ",\"chassis_id_subtype\":\"%s\",\"port_id\":", kind[l->kind < 8 ? l->kind : 0]); sb_js(s, l->port);
		sb_f(s, ",\"is_wired\":true,\"local_port_idx\":1,\"local_port_name\":\"eth0\",\"mgmt_ips\":[");
		for (int k = 0; k < l->n; k++) {
			const uint8_t *a = l->ip[k] + 1; sb_f(s, "%s\"", k ? "," : "");
			if (l->ip[k][0] == 4) sb_f(s, "%d.%d.%d.%d", a[0], a[1], a[2], a[3]);
			else {                  /* IPv6: the longest run of zeros left out */
				int at = -1, len = 1; for (int j = 0; j < 8; j++) { int e = j; while (e < 8 && !a[2 * e] && !a[2 * e + 1]) e++; if (e - j > len) { at = j; len = e - j; } }
				for (int j = 0; j < 8; j++) if (j == at) { sb_f(s, "::"); j += len - 1; } else sb_f(s, "%s%x", j && j != at + len ? ":" : "", a[2 * j] << 8 | a[2 * j + 1]);
			}
			sb_f(s, "\"");
		}
		sb_f(s, "]}");
	}
	sb_f(s, "]");
}
static void path_rows(struct sb *s)
{
	static const char *const ty[] = { "", "gateway", "uplink", "host" }, *const state[] = { "pending", "reachable", "unreachable" }; if (!path.n) return;
#define AVG(v) (unsigned long)(((v) + 32768) >> 16)
	sb_f(s, ",\"pathmon\":{\"interval\":%d,\"ema_samples\":%lu,\"targets\":[", path.every, (unsigned long)path.ema);
	for (struct probe *p = path.t; p < path.t + path.n; p++) {
		sb_f(s, "%s{\"type\":\"%s\",\"family\":\"ipv4\",\"state\":\"%s\",\"resolved\":%s,\"latency_us\":%lu,\"latency_us_ema\":%lu,\"jitter_us\":%lu,\"jitter_us_ema\":%lu,\"loss_pcm_ema\":%lu,\"samples\":%lu,\"last_update_ts\":%lld", p > path.t ? "," : "", ty[p->type], state[p->state], p->ip[0] ? "true" : "false",
			(unsigned long)p->lat, AVG(p->lat_m), (unsigned long)p->jit, AVG(p->jit_m), AVG(p->loss_m), (unsigned long)p->samples, p->samples ? clock_s() - (now_ms() - p->done) / 1000 : 0);
		if (p->type == PATH_HOST) sb_f(s, ",\"addr\":\"%d.%d.%d.%d\"", p->ip[0], p->ip[1], p->ip[2], p->ip[3]);
		sb_f(s, "}");
	}
	sb_f(s, "]}");
}
static void port_macs(struct sb *s)      /* what is plugged in, when the cable is not the way to the home network */
{
	uint8_t m[6]; uint32_t age; int n = 0, r; sb_f(s, ",\"mac_table\":[");
	for (int i = 0; (r = net_behind(i, m, &age)) >= 0; i++) if (r) sb_f(s, "%s{\"mac\":\"" MACF "\",\"age\":%lu,\"vlan\":1,\"static\":false}", n++ ? "," : "", MACA(m), (unsigned long)age / 1000);
	sb_f(s, "]");
}
/* the controller has the report: an event goes with the one after the results. 1 = and that at once */
static int reported(void) { int more = 0; quick5 = 0; for (int g = 0; g < 2; g++) { int *e = &ev[g].state; if (*e == 3) { *e = 4; ev[g].tries = 0; } else if (*e == 5) *e = 0; more |= *e == 4; } return more; }
/* Wi-Fi experience: the controller shows what the access point works out. The sums of UniFi firmware 6.8.2, as in udeco's satisfaction.go:
   link rate times free airtime (5 GHz only) and repeated frames, each averaged over five rounds, the lower one counts */
static struct score { uint32_t since, at, pk, re; uint8_t mac[6], n, phy[5], rep[5]; uint8_t real, now, anom, why; } score[NSTA];
static int phy_score(int kbps, int avail, int g)
{
	uint32_t m = (uint32_t)kbps / 100 * avail; if (!g || kbps <= 0) return 100;
	return m < 1000 ? 0 : m < 10000 ? 60 + (m - 1000) * 20 / 9000 : m < 15000 ? 80 + (m - 10000) * 10 / 5000 : m < 25000 ? 90 + (m - 15000) * 5 / 10000 : m < 150000 ? 95 + (m - 25000) * 5 / 125000 : 100;
}
static int retry_score(uint32_t re, uint32_t tries) { uint32_t p; if (tries < 30) return 100; p = (uint32_t)(100ull * re / tries); return p <= 25 ? 100 : 100 - 51 * (p - 25) / 100; }
static int clamp60(int v) { return v < 60 ? 60 : v > 100 ? 100 : v; }
static struct score *scored(const struct sta *c, int g, int avail)
{
	struct score *q = &score[c - sta]; uint32_t now = now_ms(), re, pk; int a = 0, b = 0, p, t;
	if (memcmp(q->mac, c->mac, 6) || q->since != c->since) { memset(q, 0, sizeof *q); memcpy(q->mac, c->mac, 6); q->since = c->since; q->pk = c->txp; q->re = c->retries; } else if (q->n && now - q->at < 5000) return q;
	re = c->retries - q->re; pk = c->txp - q->pk; q->re = c->retries; q->pk = c->txp; q->at = now;
	p = phy_score(c->txrate, avail, g); t = retry_score(re, pk + re);
	memmove(q->phy + 1, q->phy, 4); memmove(q->rep + 1, q->rep, 4); q->phy[0] = p; q->rep[0] = t; if (q->n < 5) q->n++;
	for (int i = 0; i < q->n; i++) { a += q->phy[i]; b += q->rep[i]; }
	a /= q->n; b /= q->n; q->real = a < b ? a : b; q->why = q->real == 100 ? 0 : a <= b ? 2 : 16; q->now = p < t ? p : t; q->anom = (a <= 79 ? 2 : 0) | (b <= 79 ? 16 : 0);
	return q;
}
static void use_row(struct sb *s, int g)
{
	const struct use *u = &use[g]; int k = chan_at(g, band[g].chan);
	if (u->on) sb_f(s, ",\"cu_total\":%d,\"cu_self_tx\":%d,\"cu_self_rx\":%d,\"cu_interf\":%d", u->total, u->tx, u->rx, u->total - u->tx - u->rx);
	else if (survey[g].done && k >= 0) sb_f(s, ",\"cu_total\":%d", survey[g].util[k]);
}
static int free_air(int g) { int k = chan_at(g, band[g].chan); return use[g].on ? 100 - (use[g].total - use[g].tx - use[g].rx) : survey[g].done && k >= 0 ? 100 - survey[g].util[k] : 100; }
static int total_of(int g) { int n = 0, t = 0; for (struct sta *c = sta; c < sta + NSTA; c++) if (c->keyed && c->bss / NBSS == g && c->bss < UP && bss[c->bss].n.vid >= 0) { t += scored(c, g, free_air(g))->real; n++; } return n ? t / n + !t : 0; }
static int note;        /* this report is an extra one that only brings an event about a client: the controller does not look at the rest */
static void report(struct sb *s, const char *url)
{
	char ip[16] = "", own[16], mask[16], gw[16]; long long upt = (ms() - boot_ms) / 1000; uint32_t mt, mu; int plug = link_up(); const char *full = plug && link_full() ? "true" : "false";
	url_ok(url, ip, NULL, NULL); ips(lease.ip, own); ips(lease.mask, mask); ips(lease.gw, gw); memory(&mt, &mu); const char *mo = model(), *md = !strcmp(mo, "UDMB") ? "UniFi AP-BeaconHD" : "UniFi AP-AC-Lite";
	sb_f(s, "{\"mac\":\"%s\",\"serial\":\"%02X%02X%02X%02X%02X%02X\",\"model\":\"%s\",\"model_display\":\"%s\",\"display_name\":\"%s\",\"type\":\"uap\",\"board_rev\":0,\"version\":\"%s\"", macs, my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5], mo, md, md, st.ver);
	sb_f(s, ",\"ip\":\"%s\",\"netmask\":\"%s\",\"gateway_ip\":\"%s\",\"hostname\":\"RE200v5\",\"inform_url\":\"%s\",\"inform_ip\":\"%s\",\"uptime\":%lld,\"time\":%lld", own, mask, gw, url, ip, upt, clock_s());
	uint8_t id[20], gm[6]; hmac_sha1((const uint8_t *)"hash_id", 7, my_mac, 6, id); sb_f(s, ",\"hash_id\":\"%02x%02x%02x%02x%02x%02x%02x%02x\"", id[0], id[1], id[2], id[3], id[4], id[5], id[6], id[7]);        /* only has to be ours and stay the same */
	if (lease.ok && arp_mac(lease.gw, gm)) sb_f(s, ",\"gateway_mac\":\"" MACF "\"", MACA(gm));
	lldp_rows(s); path_rows(s);
	snprintf(lldp_about, sizeof lldp_about, "%s %s", md, st.ver);
	sb_f(s, ",\"cfgversion\":\"%s\",\"default\":%s,\"_default_key\":%s,\"state\":%d,\"x_authkey\":\"%s\",\"x_aes_gcm\":%s,\"bootrom_version\":\"unknown\"", st.cfgv, st.adopted ? "false" : "true", st.adopted ? "false" : "true", st.adopted ? 4 : 1, st.key, st.gcm ? "true" : "false");
	sb_f(s, ",\"sshd_port\":22,\"isolated\":false,\"locating\":%s,\"selfrun_beacon\":true,\"fw_caps\":3,\"fw3_caps\":64,\"wifi_caps\":%u,\"inform_min_interval\":1,\"wifi_caps2\":128,\"has_eth1\":false,\"uplink\":\"%s\",\"spectrum_scanning\":%s%s", locating ? "true" : "false", WIFI_CAPS, wlan_air ? "ath9" : "eth0", survey[0].on == 2 || survey[1].on == 2 ? "true" : "false", quick_now() ? ",\"quickscan_scanning\":true" : ""); sb_f(s, ",\"scan_radio_table\":[]");
	sb_f(s, ",\"sys_stats\":{\"loadavg_1\":\"%lu.%02lu\",\"loadavg_5\":\"%lu.%02lu\",\"loadavg_15\":\"%lu.%02lu\",\"mem_total\":%lu,\"mem_used\":%lu,\"mem_buffer\":0},\"system-stats\":{\"cpu\":\"%lu.%02lu\",\"mem\":\"%lu.0\",\"uptime\":\"%lld\"}",
		(unsigned long)(la[0] + 500) / 100000, (unsigned long)(la[0] + 500) / 1000 % 100, (unsigned long)(la[1] + 500) / 100000, (unsigned long)(la[1] + 500) / 1000 % 100, (unsigned long)(la[2] + 500) / 100000, (unsigned long)(la[2] + 500) / 1000 % 100, (unsigned long)mt, (unsigned long)mu, (unsigned long)cpu / 1000, (unsigned long)cpu / 10 % 100, (unsigned long)(mu / (mt / 100)), upt);
	sb_f(s, ",\"if_table\":[{\"name\":\"eth0\",\"mac\":\"%s\",\"ip\":\"%s\",\"netmask\":\"%s\",\"up\":%s,\"speed\":%d,\"full_duplex\":%s,\"num_port\":1,\"signal\":0,\"rssi\":0,\"is_mesh_v3\":false", macs, own, mask, plug ? "true" : "false", plug, full); counters(s); sb_f(s, "}]");
	if (!strcmp(mo, "U7LT")) { sb_f(s, ",\"port_table\":[{\"port_idx\":1,\"name\":\"Main\",\"media\":\"FE\",\"ifname\":\"eth0\",\"poe_caps\":0,\"port_poe\":false,\"speed_caps\":1048591,\"enable\":true,\"autoneg\":true,\"op_mode\":\"switch\",\"up\":%s,\"speed\":%d,\"full_duplex\":%s,\"is_uplink\":%s", plug ? "true" : "false", plug, full, plug && !wlan_air ? "true" : "false"); counters(s); if (wlan_air) port_macs(s); sb_f(s, "}]"); }
	sb_f(s, ",\"radio_table\":[");
	/* what the hardware can do, also while the 5 GHz radio is off: two streams on both. ieee_modes: b g n / a n ac; radio_caps 16 = 2x2 */
	for (int g = 0; g < 2; g++) {
		int top; const char *preset = wlan_power(g, &top); sb_f(s, "%s{\"name\":\"wifi%d\",\"radio\":\"%s\",\"channel\":%d,\"ht\":\"%d\",\"min_txpower\":5,\"max_txpower\":%d,\"nss\":2,\"tx_power_mode\":\"%s\",\"antenna_gain\":3,\"builtin_antenna\":true,\"builtin_ant_gain\":3,\"is_11ac\":%s,\"is_11ax\":false,\"ieee_modes\":%d,\"radio_caps\":16,\"radio_caps2\":1%s,\"athstats\":{\"name\":\"wifi%d\"", g ? "," : "", g, g ? "na" : "ng", band[g].chan ? band[g].chan : g ? 36 : 1, band[g].chan ? band[g].width : 20, top ? top : 20, preset, g ? "true" : "false", g ? 21 : 10, g ? ",\"has_dfs\":false,\"has_fccdfs\":false" : "", g);
		use_row(s, g); if (total_of(g)) sb_f(s, ",\"satisfaction\":%d", clamp60(total_of(g)));       /* the controller reads channel use here */
		sb_f(s, "}"); if (top) sb_f(s, ",\"tx_power\":%d", drv[g].dbm()); if (use[g].on) sb_f(s, ",\"cu_interf\":%d", use[g].total - use[g].tx - use[g].rx); if (band[g].on) neighbours(s, g);
		sb_f(s, "}");
	}
	sb_f(s, "],\"vap_table\":["); int per[2] = { 0, 0 }, sat[2] = { 0, 0 }, rows = 0;
	EACH_BSS(b) {
		if (bss[b].n.vid < 0) continue;         /* the set-up hotspot is nobody's business */
		int g = b / NBSS, ch = band[g].chan; const char *bn = g ? "na" : "ng"; const uint8_t *m = bss[b].mac; struct vap *v = &wl[g].v[b % NBSS]; int n = 0, sum = 0, sig = 0, anom = 0, avail = free_air(g); const struct cnt *t = &tally[b]; uint32_t now = now_ms();
		sb_f(s, "%s{\"name\":\"%s\",\"radio_name\":\"wifi%d\",\"radio\":\"%s\",\"bssid\":\"" MACF "\",\"channel\":%d,\"tx_power\":%d,\"state\":\"RUN\",\"up\":true,\"usage\":\"user\",\"is_guest\":false,\"ccq\":1000,\"bw\":%d,\"id\":", rows++ ? "," : "", v->dev, g, bn, MACA(m), ch, drv[g].dbm(), band[g].width);
		sb_js(s, v->id); if (band[g].width > 20) sb_f(s, ",\"extchannel\":%d", (ch - (ch < 149 ? 36 : 149)) & 4 ? -1 : 1);       /* on which side the second 20 MHz are */
		sb_f(s, ",\"rx_crypts\":%lu,\"mac_filter_rejections\":%lu,\"essid\":", (unsigned long)t->rxbad, (unsigned long)t->refused); sb_js(s, bss[b].n.ssid); sb_f(s, ",\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_packets\":%lu,\"tx_packets\":%lu,\"rx_errors\":%lu,\"rx_dropped\":%lu,\"tx_errors\":%lu,\"tx_dropped\":%lu,\"rx_mcast\":%lu,\"rx_bcast\":%lu,\"tx_mcast\":%lu,\"tx_bcast\":%lu,\"tx_retries\":%lu,\"tx_combined_retries\":%lu,\"wifi_tx_attempts\":%lu,\"wifi_tx_dropped\":%lu,\"tx_total\":%lu,\"tx_success\":%lu,\"sta_table\":[", (unsigned long long)t->rxb, (unsigned long long)t->txb, (unsigned long)t->rxp, (unsigned long)t->txp,
			(unsigned long)t->rxbad, (unsigned long)t->rxdrop, (unsigned long)t->fail, (unsigned long)t->drops, (unsigned long)t->rxm, (unsigned long)t->rxbc, (unsigned long)t->txm, (unsigned long)t->txbc, (unsigned long)t->retries, (unsigned long)t->retries, (unsigned long)(t->txp + t->retries), (unsigned long)t->fail, (unsigned long)t->txp, (unsigned long)(t->txp - (t->fail < t->txp ? t->fail : t->txp)));
		for (struct sta *c = sta; c < sta + NSTA; c++) {
			uint8_t a[4]; if (!c->keyed || c->bss != b) continue;
			struct score *q = scored(c, g, avail); sum += q->real; sig += c->rssi; anom |= q->anom;
			const struct client *k = w_client(c->mac); uint32_t txp = c->txp + k->txp, re = c->retries + k->retries, bad = c->fail + k->fail;        /* over all its visits, so they never go back */
			sb_f(s, "%s{\"mac\":\"" MACF "\",\"bssid\":\"" MACF "\",\"chwidth\":%d,\"state_ht\":%s,\"state_pwrmgt\":%s,\"is_guest\":false,\"is_11ax\":false,\"wifi_tx_dropped\":%lu,\"tx_combined_retries\":%lu,\"tx_total\":%lu,\"wifi_tx_success\":%lu,\"satisfaction_reason\":%d,\"signal\":%d,\"noise\":%d,\"rssi\":%d,\"tx_rate\":%d,\"rx_rate\":%d,\"is_11n\":%s,\"is_11ac\":%s,\"channel\":%d,\"radio\":\"%s\",\"authorized\":true,\"state\":15,\"idletime\":%lu,\"uptime\":%lu,\"tx_retries\":%lu,\"wifi_tx_attempts\":%lu,\"satisfaction\":%d,\"satisfaction_real\":%d,\"satisfaction_now\":%d,\"anomalies\":%d,\"nss\":%d,\"rx_bytes\":%llu,\"tx_bytes\":%llu,\"rx_packets\":%lu,\"tx_packets\":%lu,\"essid\":", n++ ? "," : "",
				MACA(c->mac), MACA(m), c->bw, c->ht ? "true" : "false", c->ps ? "true" : "false", (unsigned long)bad, (unsigned long)re, (unsigned long)txp, (unsigned long)(txp > bad ? txp - bad : 0), q->why, c->rssi, noise_of(g), snr(c->rssi, g), c->txrate, c->rxrate, c->ht ? "true" : "false", c->vht ? "true" : "false", ch, bn, (unsigned long)(now - c->seen) / 1000, (unsigned long)(now - c->since) / 1000, (unsigned long)re, (unsigned long)(txp + re), clamp60(q->real), q->real, q->now, q->anom, c->two ? 2 : 1, (unsigned long long)(c->rxb + k->rxb), (unsigned long long)(c->txb + k->txb), (unsigned long)(c->rxp + k->rxp), (unsigned long)txp);
			sb_js(s, bss[b].n.ssid); if (k->ip[0]) memcpy(a, k->ip, 4);
			if (k->ip[0] || arp_ip(c->mac, a)) sb_f(s, ",\"ip\":\"%d.%d.%d.%d\"", a[0], a[1], a[2], a[3]);
			if (*k->name) { sb_f(s, ",\"hostname\":"); sb_js(s, k->name); }
			if (bss[b].n.vid > 0) sb_f(s, ",\"vlan_id\":%d", bss[b].n.vid);
			for (int i = 0; i < k->nip6; i++) { char x[40]; w_ip6(k->ip6[i], x); sb_f(s, "%s\"%s\"", i ? "," : ",\"ipv6_addresses\":[", x); }
			sb_f(s, k->nip6 ? "]}" : "}");
		}
		sb_f(s, "],\"num_sta\":%d", n); if (n) sb_f(s, ",\"avg_client_signal\":%d,\"anomalies\":%d,\"satisfaction\":%d,\"satisfaction_real\":%d", sig / n, anom, clamp60(sum / n), sum / n);
		sb_f(s, "}"); per[g] += n; sat[g] += sum;
	}
	if (wlan_air) uplink_row(s, !rows);
	sb_f(s, "],\"radio_table_stats\":["); int total = per[0] + per[1];
	for (int g = 0; g < 2; g++) {
		sb_f(s, "%s{\"name\":\"wifi%d\",\"radio\":\"%s\",\"channel\":%d,\"num_sta\":%d,\"user-num_sta\":%d,\"guest-num_sta\":0", g ? "," : "", g, g ? "na" : "ng", band[g].chan ? band[g].chan : g ? 36 : 1, per[g], per[g]);
		use_row(s, g); if (band[g].on) sb_f(s, ",\"noise\":%d,\"tx_power\":%d", noise_of(g), drv[g].dbm());
		if (per[g]) sb_f(s, ",\"satisfaction\":%d", clamp60(sat[g] / per[g]));
		sb_f(s, "}");
	}
	sb_f(s, "],\"num_sta\":%d,\"user-num_sta\":%d,\"stat\":{\"user-num_sta\":%d}", total, total, total); if (total) sb_f(s, ",\"satisfaction\":%d", clamp60((sat[0] + sat[1]) / total));
	for (int g = 0; g < 2; g++) if (ev[g].state > 3) {
		int c, w, u, l; if (ev[g].tries++ > 2 || !survey[g].have || !(c = event_row(g, &w, &u, &l))) { ev[g].state = 0; continue; }     /* three reports without an answer */
		ev[g].state = 5; sb_f(s, ",\"inform_as_notif\":true,\"notif_reason\":\"event\",\"notif_payload\":{\"event_string\":\"EVT_AP_QuickScanEvent\",\"radio\":\"%s\",\"radio_name\":\"wifi%d\",\"channel\":%d,\"width\":%d,\"center_freq\":%d,\"interference\":%d,\"utilization\":%d}", g ? "na" : "ng", g, c, w, mhz(c + w / 10 - 2), l, u);
		note = 0; break;          /* one with each report */
	}
	if (note) w_note(s, upt, clock_off * 1000 + ms());
	sb_f(s, "}");
}

/* ---- HTTP POST ---- */
static int http_full(uint8_t *in, uint32_t n)
{
	char *e = strstr((char *)in, "\r\n\r\n"), *c; if (!e) return 0;
	in[n] = 0; *e = 0; c = strcasestr((char *)in, "\r\ncontent-length:"); size_t len = c ? strtoul(c + 17, 0, 10) : 0; *e = '\r';
	return c && n - (e + 4 - (char *)in) >= len;
}
static long post(const char *url, const uint8_t *body, size_t n, uint8_t *in, size_t cap)
{
	char ip[16], h[400]; uint8_t a[4]; int port; const char *path; size_t o = 0;
	if (!url_ok(url, ip, &port, &path) || ip4(ip, a)) return -1;
	int k = snprintf(h, sizeof h, "POST %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: AirControl Agent v1.0\r\nContent-Type: application/x-binary\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n", path, ip, port, (unsigned long)n);
	memset(in, 0, cap);
	long got = tcp_talk(a, port, h, k, body, n, in, cap - 1, http_full, 10000);
	if (got <= 0) return -1;
	in[got] = 0; char *e = strstr((char *)in, "\r\n\r\n");
	if (!e || strncmp((char *)in, "HTTP/1.", 7) || got < 12) return -1;
	int code = atoi((char *)in + 9); if (code != 200) return code > 0 ? -code : -1;
	*e = 0; int chunked = strcasestr((char *)in, "\r\ntransfer-encoding: chunked") != 0; uint8_t *p = (uint8_t *)e + 4, *lim = in + got;
	if (chunked) for (;;) { char *q; size_t c = strtoul((char *)p, &q, 16); if (!(q = strstr(q, "\r\n"))) return -1; p = (uint8_t *)q + 2; if (!c) break; if (c > (size_t)(lim - p)) return -1; memmove(in + o, p, c); o += c; p += c; if (lim - p < 2) return -1; p += 2; }
	else { o = lim - p; memmove(in, p, o); }
	return o;
}

/* ---- what the controller asks for ---- */
static int macs_in(const char *in, char *out, size_t cap) /* any list of MACs -> "aa:.. bb:.." */
{
	int n = 0, bad = 0; size_t k = 0; out[0] = 0;
	for (const char *p = in; *p;) {
		p += strspn(p, " \r\n\t,"); int l = strcspn(p, " \r\n\t,"); if (!l) break;
		int ok = l == 17; for (int i = 0; ok && i < 17; i++) ok = i % 3 == 2 ? p[i] == ':' : !!strchr("0123456789abcdefABCDEF", p[i]);
		if (ok && k + 19 < cap) { k += sprintf(out + k, "%s%.17s", n++ ? " " : "", p); } else bad++;
		p += l;
	}
	if (bad) LOG("%d client addresses left out", bad);
	return n;
}
/* The controller fixes a device's model when it is adopted. Until then it follows the cable: access point, or extender. */
static const char *model(void) { return st.adopted ? st.model : wlan_air ? "UDMB" : "U7LT"; }
static int plain_word(const char *s) { for (; *s; s++) if (*s <= 32 || *s > 126 || *s == '"' || *s == '\\' || *s == '=') return 0; return 1; }
static void set_url(const char *u) { if (strcmp(u, st.url)) { if (strlen(u) < sizeof st.url && url_ok(u, (char[16]){0}, NULL, NULL)) { LOG("controller address is now %s", u); strcpy(st.url, u); } else LOG("controller address refused"); } }
static void forget(void) { int m = st.always; defaults(); st.always = m; pending[0] = 0; save(); restart("reset by the controller"); }
static void set_key(const char *k) { uint8_t b[16]; if (hex2bin(k, b, 16) || !strcasecmp(k, DEFAULT_KEY)) return; snprintf(st.key, sizeof st.key, "%s", k); { const char *m = model(); if (m != st.model) strcpy(st.model, m); } st.adopted = 1; wlan_changed(); LOG("adopted as %s", st.model); }
/* over SSH (ssh.c); taken over by the main loop: a report may be under way with the old key */
static char ad_url[128], ad_key[33];
int app_ssh_from(const uint8_t ip[4]) { char u[16] = "", a[16]; ips(ip, a); if (st.adopted || !lease.ok) return 0; if (*st.url) url_ok(st.url, u, NULL, NULL); return !strcmp(a, u) || !memcmp(ip, lease.gw, 4); }
void app_set_adopt(const char *u, const char *k) { snprintf(ad_url, sizeof ad_url, "%s", u); snprintf(ad_key, sizeof ad_key, "%s", k); }
static int adopt_now(void) { if (!*ad_key) return 0; if (!st.adopted) { set_url(ad_url); set_key(ad_key); save(); } memset(ad_key, 0, sizeof ad_key); return 1; }
static void new_cfg(const char *text)
{
	char *f = malloc(sizeof st.cfg); struct sb s = { f, 0, sizeof st.cfg, 0 }; if (!f) return;
	f[0] = 0; cfg_filter(text, &s);
	if (s.over) LOG("the controller's settings are too long for this device: keeping the old ones"); else { if (strcmp(st.cfg, f)) wlan_changed(); strcpy(st.cfg, f); path_read(); LOG("new settings, %zu bytes kept", s.n); }
	free(f);
}
static int handle(const char *js, char *tmp, size_t cap)        /* 1 = report again at once */
{
	char ty[24] = "", v[256], cv[40] = ""; int again = 0;
	json_get(js, "_type", ty, sizeof ty);
	if (json_get(js, "server_time_in_utc", v, sizeof v) > 0) { long long t = atoll(v) / 1000; if (t > 1700000000 && llabs(t - (long long)clock_s()) > 2) set_clock(t); }
	if (!strcmp(ty, "noop")) return json_get(js, "immediate", v, sizeof v) > 0 && atoi(v);
	if (!strcmp(ty, "setdefault")) forget();
	if (!strcmp(ty, "reboot")) { save(); restart("asked by the controller"); }
	if (!strcmp(ty, "setparam")) {
		if (json_get(js, "mgmt_cfg", tmp, cap) > 0) {
			cfg_get(tmp, "cfgversion", cv, sizeof cv);
			/* a key is taken only while still on the factory one */
			if (cfg_get(tmp, "authkey", v, sizeof v) && !st.adopted) set_key(v);
			if (cfg_get(tmp, "use_aes_gcm", v, sizeof v) && !strcmp(v, "true")) st.gcm = 1;
			if (cfg_get(tmp, "led_enabled", v, sizeof v)) st.led = !strcmp(v, "true");
			if (cfg_get(tmp, "inform_url", v, sizeof v)) set_url(v);
		}
		json_get(js, "cfgversion", cv, sizeof cv);
		if (json_get(js, "system_cfg", tmp, cap) > 0) new_cfg(tmp);
		if (json_get(js, "blocked_sta", tmp, cap) >= 0) { char l[sizeof st.blocked]; macs_in(tmp, l, sizeof l); if (strcmp(l, st.blocked)) { strcpy(st.blocked, l); LOG("blocked clients changed"); for (int i = 0; i < NSTA; i++) if (sta[i].used && ap_blocked(sta[i].mac)) { uint8_t m[6]; memcpy(m, sta[i].mac, 6); ap_kick(m); } } }
		if (*cv && plain_word(cv)) strcpy(pending, strcmp(cv, st.cfgv) ? cv : "");
		save(); again = 1;
	} else if (!strcmp(ty, "cmd") || !strcmp(ty, "upgrade")) {
		char c[32] = ""; json_get(js, "cmd", c, sizeof c);
		if (!strcmp(ty, "upgrade") || !strcmp(c, "upgrade")) {
			/* Ubiquiti firmware must never go onto this device: say yes, do nothing */
			if (json_get(js, "version", v, sizeof v) > 0 && strlen(v) < sizeof st.ver && plain_word(v)) strcpy(st.ver, v);
			boot_ms = ms(); LOG("upgrade to UniFi firmware ignored"); save();
		} else if (!strcmp(c, "set-adopt") || !strcmp(c, "adopt")) {
			if (json_get(js, "key", v, sizeof v) > 0) set_key(v);
			if (json_get(js, "uri", v, sizeof v) > 0) set_url(v);
			save();
		} else if (!strcmp(c, "reboot") || !strcmp(c, "restart")) { save(); restart("asked by the controller"); }
		else if (!strcmp(c, "udeco-recovery")) { to_recovery = 1; restart("upload mode asked for"); }
		else if (!strcmp(c, "setdefault")) forget();
		else if (!strcmp(c, "locate") || !strcmp(c, "set-locate") || !strcmp(c, "locate-on")) locating = 1;
		else if (!strcmp(c, "unset-locate") || !strcmp(c, "locate-off") || !strcmp(c, "stop-locate")) locating = 0;
		else if ((!strcmp(c, "kick-sta") || !strcmp(c, "block-sta") || !strcmp(c, "unblock-sta")) && json_get(js, "mac", v, sizeof v) > 0) {
			char m[32]; if (macs_in(v, m, sizeof m) != 1) return 1;
			for (char *p = m; *p; p++) if (*p >= 'A' && *p <= 'F') *p |= 32;
			if (*c != 'k') { char *p = strcasestr(st.blocked, m); if (*c == 'b' && !p && strlen(st.blocked) + 19 < sizeof st.blocked) { if (*st.blocked) strcat(st.blocked, " "); strcat(st.blocked, m); } if (*c == 'u' && p) { char *e = p + 17; if (*e == ' ') e++; memmove(p, e, strlen(e) + 1); int l = strlen(st.blocked); if (l && st.blocked[l - 1] == ' ') st.blocked[l - 1] = 0; } save(); }
			uint8_t mb[6]; for (int i = 0; i < 6; i++) mb[i] = strtoul(m + 3 * i, 0, 16);
			if (*c != 'u') ap_kick(mb);
		} else if (!strcmp(c, "scan")) wlan_scan(-1, 1);
		else if (!strcmp(c, "scan_band")) { int g = json_get(js, "band", v, sizeof v) <= 0 ? -1 : !strcmp(v, "na") ? 1 : !strcmp(v, "ng") ? 0 : -1; if (g < 0 || !band[g].on) { LOG("scan of a band we do not have"); return 0; } wlan_scan(g, 1); }
		else if (!strcmp(c, "spectrum-scan") || !strcmp(c, "quick-scan")) {
			int all = *c == 's', b = all || json_get(js, "scan-band", v, sizeof v) <= 0 ? -1 : atoi(v), w = json_get(js, "scan-bw", v, sizeof v) > 0 ? atoi(v) : 0;
			if (!all && b != 0 && b != 1) { LOG("quick scan of a band we do not have"); return 0; }
			if (survey[0].on > 1 || survey[1].on > 1) LOG("%s left out: one is running", c);
			else if (!all && !band[b].on) quick5 = 1;
			else for (int i = 0; i < 2; i++) if (band[i].on && (all || i == b)) { wlan_scan(i, all ? 2 : 3); ev[i].state = 1; ev[i].ask = all ? 0 : w >= 80 ? 4 : w >= 40 ? 2 : 1; if (all) ev[i].gone = 1; }         /* the button on the page: all widths, the old table goes at once */
		}
		else { LOG("command not supported: %.31s", c); return 0; }
		again = 1;
	}
	return again;
}


/* ---- talk to the controller ---- */
static int candidate(int i, char *u, size_t n)
{
	u[0] = 0;
	if (i == 0) snprintf(u, n, "%s", st.url);
	if (i == 1 && lease.n43 >= 6 && lease.opt43[0] == 1 && lease.opt43[1] == 4) snprintf(u, n, "http://%d.%d.%d.%d:8080/inform", lease.opt43[2], lease.opt43[3], lease.opt43[4], lease.opt43[5]);
	if (i == 2 && lease.gw[0]) snprintf(u, n, "http://%d.%d.%d.%d:8080/inform", lease.gw[0], lease.gw[1], lease.gw[2], lease.gw[3]);
	return *u != 0;
}
static int inform(int *interval)        /* 1 = go again at once */
{
	static char js[BIG], w[BIG], t[BIG]; static int which; char url[128]; int again = 0; long n = -1; uint8_t iv[16]; uint32_t t0 = now_ms();
	if (*st.url && fails < 6) which = 0;
	for (int i = 0; i < 3 && !candidate(which, url, sizeof url); i++) which = (which + 1) % 3;
	if (!*url) return 0;
	struct sb s = { js, 0, BIG, 0 }; for (int i = 0; i < 4; i++) { uint32_t r = rnd32(); memcpy(iv + 4 * i, &r, 4); }
	report(&s, url);
	if (!s.over && (n = inform_encode(my_mac, st.key, st.gcm, iv, js, s.n, (uint8_t *)w, BIG)) > 0) { busy_ms += now_ms() - t0; n = post(url, (uint8_t *)w, n, (uint8_t *)js, BIG); }
	idle(); t0 = now_ms();
	if (n > 0) {
		long k = inform_decode((uint8_t *)js, n, st.key, w, BIG); char v[16];
		if (k >= 0) {
			if (fails || strcmp(url, st.url)) LOG("controller answers at %s", url);
			if (!note) again |= reported();
			w_noted(1);
			fails = 0; if (!*st.url || (strcmp(st.url, url) && which)) { strcpy(st.url, url); which = 0; if (st.adopted) save(); }
			if (json_get(w, "interval", v, sizeof v) > 0 && atoi(v) > 0) *interval = atoi(v) > 60 ? 60 : atoi(v);
			again |= handle(w, t, BIG);
			if (*pending) { LOG("settings %s in use", pending); strcpy(st.cfgv, pending); pending[0] = 0; save(); }
		} else { n = 0; LOG("unreadable answer from %s", url); }
	}
	busy_ms += now_ms() - t0;
	/* 404 = seen but not adopted yet: that is an answer too */
	if (n == -404 && !st.adopted) { if (fails || strcmp(url, st.url)) LOG("waiting for adoption at %s", url); fails = 0; strcpy(st.url, url); which = 0; }
	else if (n <= 0) { if (!(fails++ % 10)) LOG("no answer from %s (%ld)", url, n); if (!*st.url || fails >= 6) which = (which + 1) % 3; }
	return again;
}

/* ---- buttons and lights, called from idle() ---- */
/* power blinks until somebody has set the unit up; the controller can switch all lamps off */
static unsigned app_lamps(uint32_t t)
{
	if (st.adopted && !st.led) return 0;
	return (st.adopted || *web.adm || t / 500 & 1 ? LAMP_POWER : 0) | wlan_lamps() | (link_up() ? LAMP_LAN : 0);
}
static int want_mode, want_reset; static uint32_t flash_at; static int flashing;
void app_buttons(int reset, int wps)
{
	static struct btn b; static uint32_t since; uint32_t t = now_ms();
	if (btn_poll(&b, wps, t)) want_mode ^= 1;
	if (!reset) { if (since && t - since >= 5000) want_reset = 1; since = 0; } else if (!since) since = t | 1;
	int v = flashing ? flash_led(t - flash_at) : -1;
	if (v < 0) flashing = 0;
	if (flashing) lights(v ? 0x7f : 0); else if (locating) lights(t / 500 & 1 ? 0x7f : 0); else lights(app_lamps(t));
}
static void flash_leds(void) { flash_at = now_ms(); flashing = 1; while (flashing) idle(); }

/* ---- for the web page ---- */
int app_adopted(void) { return st.adopted; } const char *app_url(void) { return fails || !*st.url ? "" : st.url; } long app_uptime(void) { return ms() / 1000; }
int app_save(void) { int r = save(); wlan_changed(); return r; }
void app_always(int on) { st.always = on; }
void app_factory(void) { want_reset = 1; }
static uint32_t new_len; void app_flash(uint32_t n) { new_len = n; restart("installing the new program"); }

static int marked; int app_good(void) { return marked > 0; }
static void good_tick(int64_t t) { if (marked || t <= 30000) return; marked = mark_good() ? -1 : 1; LOG(marked > 0 ? "marked this start as good" : "cannot mark this start as good"); }
static void why_ended(void)
{
	static const char *const nm[] = { "radio starting", "radio up", "scanning", "serving networks", "client joined", "5 GHz radio starting", "5 GHz radio up", "5 GHz radio off", "5 GHz radio up" }; struct lastrun r[2]; int n = last_run(r);
	if (n < 0) { LOG("last run: no record"); return; }
	const char *w = r->stage ? nm[r->stage - ST_RADIO] : "before the radio started", *no = five_risk(r, n);
	if (r->end == ST_PLANNED) LOG("last run: ended by a planned restart"); else if (r->end == ST_CRASH) LOG("last run: CRASHED, stage: %s", w);
	else LOG("last run: stopped without warning, stage: %s. Power was cut or dipped, or the watchdog fired", w);
	if (no) wlan_five_no(no);
}
uint32_t app_cpu(void) { return (cpu + 500) / 1000; }
static void load_avg(void) { static const uint16_t w[] = { 3935, 952, 328 }; for (int i = 0; i < 3; i++) la[i] += ((int)cpu - (int)la[i]) * w[i] / 10000; }       /* every 30 s: 1 - e^(-30/60), /300, /900, as on Linux */
void app_run(void)
{
	int interval = 10, quick = 0; int64_t next = 0, cpu_at = 0;
	sprintf(macs, "%02x:%02x:%02x:%02x:%02x:%02x", my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5]);
	load(); LOG("started: %s, role: %s", macs, MODE_NAME);
	why_ended(); board_box_open();
	for (;;) {
		idle(); { uint32_t a = now_ms(), d; wlan_tick(); d = now_ms() - a; if (d > 1) busy_ms += d; }        /* commands to the radios, keys; the empty rounds are waiting */
		log_flush(); int64_t t = ms();
		if (asked_restart) { LOG("restarting: %s", restart_why); for (uint32_t e = now_ms(); now_ms() - e < 60;) { idle(); log_flush(); } if (!marked && lease.ok) mark_good();        /* somebody could reach us: three quick restarts on purpose are not three failed starts */
			wlan_down(); stage(ST_PLANNED); if (to_recovery) board_recovery(); if (new_len) { uint32_t cap; flash_new(board_big(&cap), new_len); } board_restart(); }
		if (want_reset) { LOG("reset button: factory settings"); flash_leds(); defaults(); memset(&web, 0, sizeof web); save(); restart("factory reset"); continue; }
		if (want_mode) { want_mode = 0; st.always = !st.always; int bad = save(); wlan_changed(); LOG("WPS pressed twice: %s", MODE_NAME); if (!bad) flash_leds(); }
		good_tick(t); if (adopt_now()) next = 0;
		if (t - cpu_at >= 30000) { static uint32_t was; uint32_t us = board_spent() - was; was += us; cpu = (uint32_t)((busy_ms * 1000ull + us) * 100 / (uint32_t)(t - cpu_at)); if (cpu > 100000) cpu = 100000; load_avg(); busy_ms = 0; cpu_at = t; }
		static int sdone; if (sdone != survey[0].done + survey[1].done) { sdone = survey[0].done + survey[1].done; if (st.adopted) next = 0; }     /* results at once */
		static int64_t note_at; if (!st.adopted) w_forget();
		if (lease.ok && t < next && t >= note_at && w_waiting() && st.adopted && !fails && clock_off && !wlan_elsewhere()) {
			note = 1; if (inform(&interval) && next > ms() + 500) next = ms() + 500;
			note = 0; w_noted(0); note_at = ms() + 250; continue;
		}
		if (lease.ok && t >= next && !wlan_elsewhere()) { int a = inform(&interval); if (a && quick < 5) { quick++; next = ms() + 500; } else { quick = 0; next = ms() + interval * 1000; } }
	}
}
