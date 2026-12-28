/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* The web page: first set-up on the hotspot, later status and settings. For homes without a UniFi controller; with one it mostly shows status. */
#include "app.h"
#include "net.h"
#include "ap.h"
#include "../agent/proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef BUILD
#define BUILD "pc"
#endif
const char build_name[] = BUILD;
static const uint8_t page[] = {
#include "page.inc"
};
static const uint8_t font[] = {
#include "font.inc"
};
#ifdef UPDKEY                           /* lets the person who built this program install the next one over the network, without the page's password */
static const uint8_t updkey[] = { UPDKEY };
#endif
static char token[33]; static long token_at, bad_at;     /* in seconds of app_uptime, which does not wrap */ static int bad; static uint32_t newlen;
static int eq(const char *a, const char *b, int n) { int x = 0; for (int i = 0; i < n; i++) x |= a[i] ^ b[i]; return !x; }
static void hexof(char *o, const uint8_t *b, int n) { for (int i = 0; i < n; i++) sprintf(o + 2 * i, "%02x", b[i]); }
static void pwhash(const char *pw, const char *salt, char out[73]) { uint8_t k[32]; pbkdf2(pw, (const uint8_t *)salt, 8, k); memcpy(out, salt, 8); hexof(out + 8, k, 32); }
static void new_token(void) { for (int i = 0; i < 4; i++) sprintf(token + 8 * i, "%08lx", (unsigned long)rnd32()); token_at = app_uptime(); }
static void answer(struct conn *c, const char *code, const char *type, const void *b, uint32_t n, const char *more)
{
	c->body = b; c->bn = n;
	c->hn = snprintf(c->head, sizeof c->head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %lu\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n%sConnection: close\r\n\r\n", code, type, (unsigned long)n, more);
}
static void text(struct conn *c, const char *code, const char *msg) { struct sb s = { c->text, 0, sizeof c->text, 0 }; sb_f(&s, "{\"error\":"); sb_js(&s, msg); sb_f(&s, "}"); answer(c, code, "application/json", c->text, s.n, ""); }
static void okay(struct conn *c, const char *more) { strcpy(c->text, "{\"ok\":true}"); answer(c, "200 OK", "application/json", c->text, 11, more); }
static int header(const char *in, const char *name, char *out, size_t cap)
{
	const char *e = strstr(in, "\r\n\r\n"), *p = strcasestr(in, name); size_t n; if (!p || !e || p > e) return 0;
	p += strlen(name); while (*p == ' ') p++;
	n = strcspn(p, "\r\n"); if (n >= cap) return 0;
	memcpy(out, p, n); out[n] = 0; return 1;
}
/* our session among the cookies; the browser may send others that an earlier device left behind at this address */
static int session(const char *in)
{
	const char *e = strstr(in, "\r\n\r\n"), *p = strcasestr(in, "\r\ncookie:"); if (!*token || app_uptime() - token_at >= 1800 || !p || !e || p > e) return 0;
	for (p += 9; ; p++) { while (*p == ' ') p++; size_t n = strcspn(p, ";\r\n"); if (n == 34 && p[0] == 's' && p[1] == '=' && eq(p + 2, token, 32)) return 1; p += n; if (*p != ';') return 0; }
}
static const char *sec_word(int s) { return !(s & ~(SEC_PMF | SEC_ODD)) ? "" : s & (SEC_PSK | SEC_SAE) && s & SEC_CCMP && !(s & SEC_ODD && s & (SEC_PMF | SEC_SAE)) ? "ok" : "no"; }
static const char *const bands[] = { "2.4 GHz", "5 GHz" };
static void status(struct sb *s, int in, int hot)
{
	const uint8_t *i = lease.ip; int n = 0;
	sb_f(s, "{\"setup\":%s,\"in\":%s,\"hot\":%s,\"adopted\":%s,\"build\":\"%s\",\"cpu\":%lu,\"uptime\":%ld,\"role\":\"%s\",\"always\":%s,\"state\":", *web.adm ? "false" : "true", in ? "true" : "false", hot ? "true" : "false", app_adopted() ? "true" : "false", build_name, (unsigned long)app_cpu(), app_uptime(), wlan_air ? "extender" : "ap", app_mode() ? "true" : "false");
	sb_js(s, wlan_state()); sb_f(s, ",\"cable\":%d,\"ip\":\"%d.%d.%d.%d\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"", link_up(), i[0], i[1], i[2], i[3], my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5]);
	if (in || !*web.adm) {
		sb_f(s, ",\"up\":"); sb_js(s, wlan_air && uplink.st == UP_ON ? uplink.wds ? "UniFi mesh" : bss[UP].n.ssid : web.ssid); sb_f(s, ",\"ap\":"); sb_js(s, *web.ap_ssid ? web.ap_ssid : web.ssid);
		if (wlan_air && uplink.st == UP_ON) sb_f(s, ",\"signal\":%d,\"rate\":%d,\"upband\":\"%s\"", up->rssi, up->txrate / 1000, bands[uplink.g]);
	}
	if (in) {
		sb_f(s, ",\"controller\":"); sb_js(s, app_url()); sb_f(s, ",\"channel\":%d,\"bands\":[", band[0].chan);
		for (int g = 0; g < 2; g++) {
			int k = 0; for (struct sta *c = sta; c < sta + NSTA; c++) k += c->keyed && band_of(c->bss) == g;
			sb_f(s, "%s{\"band\":\"%s\",\"on\":%s,\"nets\":%d,\"channel\":%d,\"width\":%d,\"clients\":%d,\"why\":", g ? "," : "", bands[g], band[g].on ? "true" : "false", band[g].n, band[g].chan, band[g].width, k); sb_js(s, g ? wlan_five() : ""); sb_f(s, "}");
		}
		sb_f(s, "],\"clients\":[");
		for (struct sta *c = sta; c < sta + NSTA; c++) if (c->keyed) {
			uint8_t a[4] = { 0 }; arp_ip(c->mac, a);
			sb_f(s, "%s{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"ip\":\"%d.%d.%d.%d\",\"band\":\"%s\",\"signal\":%d,\"rate\":%d,\"up\":%lu,\"down\":%lu}", n++ ? "," : "", c->mac[0], c->mac[1], c->mac[2], c->mac[3], c->mac[4], c->mac[5], a[0], a[1], a[2], a[3], bands[band_of(c->bss)], c->rssi, c->txrate / 1000, (unsigned long)(c->rxb >> 10), (unsigned long)(c->txb >> 10));
		}
		sb_f(s, "]");
	}
	sb_f(s, "}");
}
static void networks(struct sb *s)      /* one line for each name, strongest first */
{
	int n = 0; uint8_t used[NNEAR] = { 0 }; uint32_t t = now_ms(); sb_f(s, "{\"scanning\":%s,\"list\":[", wlan_scanning() ? "true" : "false");
	for (int k = 0; k < 40; k++) {
		int b = -1; for (int i = 0; i < nnear; i++) if (!used[i] && *near[i].ssid && t - near[i].seen < 900000 && (b < 0 || near[i].rssi > near[b].rssi)) b = i;
		if (b < 0) break;
		int dup = 0, on = 0; for (int i = 0; i < nnear; i++) if (!strcmp(near[i].ssid, near[b].ssid)) { if (t - near[i].seen < 900000) on |= 1 << (near[i].ch > 14); dup |= used[i] == 2; if (i != b && used[i] != 2) used[i] = 1; }
		used[b] = 2; if (dup || !memcmp(near[b].bssid + 1, my_mac + 1, 5) || !strcmp(near[b].ssid, mesh.ssid)) continue;
		sb_f(s, "%s{\"ssid\":", n++ ? "," : ""); sb_js(s, near[b].ssid); sb_f(s, ",\"signal\":%d,\"channel\":%d,\"bands\":\"%s\",\"sec\":\"%s\"}", near[b].rssi, near[b].ch, on == 3 ? "2.4 and 5 GHz" : bands[on == 2], sec_word(near[b].sec));
	}
	sb_f(s, "]}");
}
static int good_ssid(const char *s) { int n = strlen(s); if (n < 1 || n > 32) return 0; for (; *s; s++) if ((uint8_t)*s < 32) return 0; return 1; }
static int good_psk(const char *s) { int n = strlen(s); if (!n) return 1; if (n < 8 || n > 63) return 0; for (; *s; s++) if (*s < 32 || *s > 126) return 0; return 1; }
static int field(const char *js, const char *k, char *o, size_t cap) { char t[400]; o[0] = 0; int n = json_get(js, k, t, sizeof t); if (n < 0) return 0; if ((size_t)n >= cap) return -1; memcpy(o, t, n + 1); return 1; }
static void save_answer(struct conn *c, const char *more) { if (app_save()) text(c, "500 Error", "Saving failed. The settings last until the next restart."); else okay(c, more); }
void web_request(struct conn *c, char *body, uint32_t n)
{
	char *in = (char *)c->in, host[64] = "", from[80] = "", me[20], path[40]; const uint8_t *ip = c->hot ? hot_ip : lease.ip; int post = !strncmp(in, "POST ", 5);
	if (!post && strncmp(in, "GET ", 4)) { text(c, "405 Not allowed", "not supported"); return; }
	const char *p = in + 4 + post; size_t pl = strcspn(p, " ?\r\n"); if (pl >= sizeof path) pl = 0; memcpy(path, p, pl); path[pl] = 0;
	sprintf(me, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]); header(in, "\r\nhost:", host, sizeof host); if (strlen(host) > 3 && !strcmp(host + strlen(host) - 3, ":80")) host[strlen(host) - 3] = 0;
	if (strcmp(host, me)) {                 /* every other name: phones open the page by themselves; and no foreign site gets to talk to us */
		char l[60]; sprintf(l, "Location: http://%s/\r\n", me); if (post) text(c, "403 Forbidden", "wrong address"); else answer(c, "302 Found", "text/plain", "", 0, l);
		return;
	}
	/* another site open in the same browser can send a form to our address, too: it must not set up a new unit */
	if (post && strcasestr(in, "\r\norigin:") && (!header(in, "\r\norigin:", from, sizeof from) || strncmp(from, "http://", 7) || (strcmp(from + 7, me) && (strncmp(from + 7, me, strlen(me)) || strcmp(from + 7 + strlen(me), ":80"))))) { text(c, "403 Forbidden", "wrong address"); return; }
	int logged = session(in), key = 0;
#ifdef UPDKEY           /* the builder may read the log, too: with this key a new program can be installed anyway */
	{ uint8_t m[20]; char h[41], k[64]; if (!post && !strcmp(path, "/api/log") && header(in, "\r\nx-key:", k, sizeof k) && strlen(k) == 40) { hmac_sha1(updkey, sizeof updkey, (const uint8_t *)"log", 3, m); hexof(h, m, 20); key = eq(h, k, 40); } }
#endif
	if (c->hot && !key) web_seen = now_ms() | 1; if (logged) token_at = app_uptime();
	/* first set-up only while nobody has taken the unit over. The hotspot also appears when a managed unit loses its uplink: then it is open to strangers */
	int fresh = !*web.adm && !app_adopted(); struct sb s = { c->text, 0, sizeof c->text, 0 };
	if (!post) {
		if (!strcmp(path, "/")) { answer(c, "200 OK", "text/html; charset=utf-8", page, sizeof page, "Content-Encoding: gzip\r\n"); return; }
		if (!strcmp(path, "/font.woff2")) { answer(c, "200 OK", "font/woff2", font, sizeof font, ""); return; }
		if (!strcmp(path, "/api/status")) { status(&s, logged, c->hot); answer(c, "200 OK", "application/json", c->text, s.n, ""); return; }
		if (!strcmp(path, "/api/networks") && (logged || fresh)) { if (!survey[1].on && now_ms() - survey[1].end > 60000) wlan_scan(1, 1);     /* costs the hotspot nothing: the other radio */ networks(&s); answer(c, "200 OK", "application/json", c->text, s.n, ""); return; }
		if (!strcmp(path, "/api/log") && (logged || key)) { int k; const char *l = app_log(&k); if (k > (int)sizeof c->text) { l += k - sizeof c->text; k = sizeof c->text; while (k && l[-1]) l++, k--; } memcpy(c->text, l, k); for (int i = 0; i < k; i++) if (!c->text[i]) c->text[i] = '\n'; answer(c, "200 OK", "text/plain; charset=utf-8", c->text, k, ""); return; }
		if (c->hot && strncmp(path, "/api", 4)) { answer(c, "302 Found", "text/plain", "", 0, "Location: /\r\n"); return; }
		text(c, strncmp(path, "/api", 4) ? "404 Not found" : "401 Unauthorized", "Please log in."); return;
	}
	if (!strcmp(path, "/update")) {
		int may = logged; char k[64] = "";
#ifdef UPDKEY
		uint8_t m[20]; char h[41]; if (!may && header(in, "\r\nx-key:", k, sizeof k) && strlen(k) == 40) { hmac_sha1(updkey, sizeof updkey, (uint8_t *)body, n, m); hexof(h, m, 20); may = eq(h, k, 40); }
#endif
		(void)k; if (!may) { text(c, "401 Unauthorized", "Please log in."); return; }
		if (!image_ok((uint8_t *)body, n)) { text(c, "400 Bad request", "This is not a complete udeco file for the RE200 v5."); return; }
		uint32_t cap; memmove(board_big(&cap), body, n); newlen = n; logf_("new program received, %lu bytes", (unsigned long)n); okay(c, ""); c->act = 2; return;
	}
	char js[1024]; if (n >= sizeof js) { text(c, "400 Bad request", "too long"); return; }
	memcpy(js, body, n); js[n] = 0;
	if (!strcmp(path, "/api/login")) {
		char pw[65], h[73] = ""; if (bad >= 5 && app_uptime() - bad_at < 30) { text(c, "429 Wait", "Too many wrong passwords. Wait 30 seconds."); return; }
		if (!*web.adm) { text(c, "400 Bad request", "No password has been set yet."); return; }
		if (field(js, "password", pw, sizeof pw) == 1) pwhash(pw, web.adm, h);
		if (!*h || !eq(h, web.adm, 72)) { bad = bad >= 5 ? 1 : bad + 1; bad_at = app_uptime(); text(c, "401 Unauthorized", "Wrong password."); return; }
		bad = 0; new_token(); char l[90]; sprintf(l, "Set-Cookie: s=%s; HttpOnly; SameSite=Strict; Path=/\r\n", token); okay(c, l); return;
	}
	if (!logged && !fresh) { text(c, "401 Unauthorized", "Please log in."); return; }
	if (!strcmp(path, "/api/setup")) {
		struct webconf w = web; char pw[65]; int q;
		if ((q = field(js, "password", pw, sizeof pw)) && (q < 0 || strlen(pw) < 8)) { text(c, "400 Bad request", "The password for this page needs 8 to 64 characters."); return; }
		if (!q && !*web.adm) { text(c, "400 Bad request", "Choose a password for this page."); return; }
		char t[65]; const char *why = 0;
		if ((q = field(js, "ssid", t, 33)) < 0 || (q && *t && !good_ssid(t))) why = "This network name cannot be used."; else if (q) { strcpy(w.ssid, t); w.psk[0] = 0; }
		if ((q = field(js, "psk", t, 65)) < 0 || (q && !good_psk(t))) why = why ? why : "A Wi-Fi password has 8 to 63 characters."; else if (q) strcpy(w.psk, t);
		if ((q = field(js, "ap_ssid", t, 33)) < 0 || (q && *t && !good_ssid(t))) why = why ? why : "This name for the extended network cannot be used."; else if (q) strcpy(w.ap_ssid, t);
		if ((q = field(js, "ap_psk", t, 65)) < 0 || (q && !good_psk(t))) why = why ? why : "The password for the extended network needs 8 to 63 characters."; else if (q) strcpy(w.ap_psk, t);
		if (why) { text(c, "400 Bad request", why); return; }
		if (*pw) { char salt[9]; sprintf(salt, "%08lx", (unsigned long)rnd32()); pwhash(pw, salt, w.adm); new_token(); }
		web = w; char l[90] = ""; if (*pw) sprintf(l, "Set-Cookie: s=%s; HttpOnly; SameSite=Strict; Path=/\r\n", token);
		logf_("web page: settings changed"); save_answer(c, l); return;
	}
	if (!strcmp(path, "/api/scan")) { wlan_scan(-1, 1); okay(c, ""); return; }
	if (!logged) { text(c, "401 Unauthorized", "Please log in."); return; }
	if (!strcmp(path, "/api/role")) { char v[8] = ""; json_get(js, "always", v, sizeof v); app_always(!strcmp(v, "true")); save_answer(c, ""); return; }
	if (!strcmp(path, "/api/restart")) { okay(c, ""); c->act = 4; return; }
	if (!strcmp(path, "/api/factory")) { okay(c, ""); c->act = 5; return; }
	text(c, "404 Not found", "not here");
}
void web_sent(struct conn *c) { if (c->act == 2) app_flash(newlen); if (c->act == 4) app_restart("asked for on the web page"); if (c->act == 5) app_factory(); }
