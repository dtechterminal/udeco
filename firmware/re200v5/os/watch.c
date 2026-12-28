/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "watch.h"
#include "net.h"
#include "../agent/proto.h"
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define NCLIENT 48                      /* twice the places in sta[], so there is always one to give away */
static struct client cl[NCLIENT];
enum { E_ASSOC, E_LEAVE, E_GOOD, E_BAD, E_SOFT, E_FIXUP };
static struct note { u8 type, mac[6], slow; int8_t rssi; char dev[16]; u32 at; struct att a; } notes[48]; static int nnote, offered; static u32 seq, lost;         /* slow: DNS questions nobody answered */
#define NNOTE ((int)(sizeof notes / sizeof *notes))
static u32 g16(const u8 *p) { return p[0] << 8 | p[1]; }
static u32 stamp(void) { u32 t = now_ms(); return t - !t; }
static struct client *get(const u8 *mac) { for (int i = 0; i < NCLIENT; i++) if (cl[i].at && !memcmp(cl[i].mac, mac, 6)) return &cl[i]; return 0; }
const struct client *w_client(const u8 *mac) { static const struct client none; const struct client *c = get(mac); return c ? c : &none; }
static struct client *place(const u8 *mac)
{
	struct client *c = get(mac), *o = 0; u32 t = now_ms(); if (c) return c;
	for (c = cl; c < cl + NCLIENT; c++) { if (!c->at) { o = c; break; } if (!c->here && (!o || t - c->at > t - o->at)) o = c; }
	if (!o) return 0;
	memset(o, 0, sizeof *o); memcpy(o->mac, mac, 6); o->at = stamp(); return o;
}

/* ---- events ---- */
static void put(int type, const struct client *c, int rssi, u32 at)
{
	struct note *e; if (nnote == NNOTE) { int k = !!offered; memmove(notes + k, notes + k + 1, (NNOTE - 1 - k) * sizeof *notes); nnote--; if (!lost++) logf_("too many client events at once: the oldest are left out"); }
	e = &notes[nnote++]; memset(e, 0, sizeof *e); e->type = type; memcpy(e->mac, c->mac, 6); memcpy(e->dev, c->dev, sizeof e->dev); e->rssi = rssi; e->at = at; e->a = c->a;
	for (int i = 0; i < 12; i++) if (c->dns[i].id && at - c->dns[i].at >= 5000) e->slow++;
}
static int now_rssi(const struct client *c) { for (int i = 0; i < NSTA; i++) if (sta[i].used && !memcmp(sta[i].mac, c->mac, 6)) return sta[i].rssi; return c->a.rssi; }
static void result(struct client *c, int type) { if (!c->a.seq) c->a.seq = ++seq; put(type, c, now_rssi(c), stamp()); }
static int complete(const struct att *a) { return a->how && a->data && a->dnsr; }
/* Its DNS goes over TLS, which nobody can read here: no verdict rather than a wrong one */
static int unseen(const struct att *a) { return a->dot && !a->dnsq && a->how && a->data; }
static void done(struct client *c) { struct att *a = &c->a; if (a->on && a->open && complete(a)) { result(c, a->soft ? E_FIXUP : E_GOOD); a->on = 0; } }
static void retire(struct client *c)    /* it left or starts again before there was a verdict */
{
	struct att *a = &c->a; done(c); if (a->on && a->open && !a->soft && !a->held && !unseen(a)) result(c, E_SOFT);
	a->on = 0;
}
static struct client *begin(const u8 *mac, int b, int rssi)
{
	struct client *c; struct att *a; if (b >= UP || bss[b].n.vid < 0 || !(c = place(mac)) || c->here) return 0;    /* the set-up hotspot is nobody's business. here: somebody else uses its address, or it must prove first that it is gone */
	a = &c->a; if (a->on && (a->open || a->b != b)) retire(c);
	if (!a->on) { memset(a, 0, sizeof *a); memset(c->dns, 0, sizeof c->dns); a->on = 1; a->b = b; a->start = stamp(); snprintf(c->dev, sizeof c->dev, "%s", wlan_net(b)); }
	if (!a->rssi) a->rssi = rssi;
	c->at = stamp(); return c;
}
void w_try(const u8 *mac, int b, int rssi) { begin(mac, b, rssi); }
void w_auth(const u8 *mac, int b, int rssi) { struct client *c = begin(mac, b, rssi); if (c) c->a.auth = stamp(); }
void w_assoc(const struct sta *s) { struct client *c = begin(s->mac, s->bss, s->rssi); if (c) c->a.assoc = stamp(); }
void w_bad(const u8 *mac, int b, int join) { struct client *c = begin(mac, b, 0); if (c) { u16 *n = join ? &c->a.assoc_bad : &c->a.wpa_bad; if (*n < 999) ++*n; } }
void w_open(const struct sta *s)
{
	struct client *c = begin(s->mac, s->bss, s->rssi); int vid; if (!c) return;
	vid = bss[s->bss].n.vid; if (c->vid != vid) { memset(c->ip, 0, 4); memset(c->gw, 0, 4); c->nip6 = 0; c->vid = vid; }        /* addresses of another network */
	c->here = 1; c->a.open = stamp(); c->a.sae = s->akm == 8; put(E_ASSOC, c, s->rssi, c->a.open);
}
void w_left(const struct sta *s, u32 when)
{
	struct client *c = s->bss < UP && bss[s->bss].n.vid >= 0 && s->keyed ? get(s->mac) : 0; if (!c || !c->here) return;
	c->rxb += s->rxb; c->txb += s->txb; c->rxp += s->rxp; c->txp += s->txp; c->retries += s->retries; c->fail += s->fail;
	retire(c); put(E_LEAVE, c, s->rssi, when); c->here = 0; c->at = stamp();
}
void w_renamed(void) { for (int i = 0; i < NSTA; i++) { struct client *c = sta[i].keyed && sta[i].bss < UP ? get(sta[i].mac) : 0; if (c && c->here) snprintf(c->dev, sizeof c->dev, "%s", wlan_net(sta[i].bss)); } }
void w_tick(void)
{
	static u32 last; u32 t = now_ms(); if (t - last < 500) return; last = t;
	for (struct client *c = cl; c < cl + NCLIENT; c++) {
		struct att *a = &c->a; if (!c->at) continue;
		if (c->here) { int k = 0; while (k < NSTA && !(sta[k].keyed && !memcmp(sta[k].mac, c->mac, 6))) k++; c->here = k < NSTA; c->at = stamp(); } else if (!a->on && t - c->at > 86400000u) { memset(c, 0, sizeof *c); continue; }
		if (!a->on) continue;
		if (!a->open) { if (t - a->start >= 30000) { if (a->assoc || a->wpa_bad || a->assoc_bad) result(c, E_BAD); a->on = 0; } }        /* one frame and no more is no attempt */
		else if (a->soft || a->held) { if (t - (a->soft ? a->soft : a->held) > 120000) a->on = 0; }
		else if (t - a->open >= 30000) { if (unseen(a)) a->held = stamp(); else { result(c, E_SOFT); a->soft = stamp(); } }
	}
}
int w_waiting(void) { return nnote; }
void w_forget(void) { nnote = offered = 0; }
void w_noted(int ok) { if (offered && ok && nnote) memmove(notes, notes + 1, --nnote * sizeof *notes); offered = 0; }
static unsigned long us(u32 a, u32 b) { return a && b && (int32_t)(b - a) > 0 ? (unsigned long)(b - a) * 1000 : 0; }
void w_note(struct sb *s, long long up, long long epoch)
{
	static const char *const nm[] = { "association", "sta_leave", "success", "failure", "soft failure", "fixup" }; static u32 run; u32 t = now_ms(); if (!nnote) return;
	const struct note *e = notes; const struct att *a = &e->a; const u8 *m = e->mac; long long seen = up - (t - e->at) / 1000; offered = 1; if (seen < 0) seen = 0;
	sb_f(s, ",\"inform_as_notif\":true,\"notif_reason\":\"event\",\"notif_payload\":{\"message_type\":\"STA_ASSOC_TRACKER\",\"event_type\":\"%s\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"vap\":", nm[e->type], m[0], m[1], m[2], m[3], m[4], m[5]);
	sb_js(s, e->dev); sb_f(s, ",\"assoc_status\":0,\"last_seen\":%lld", seen);
	/* no signal with an association, like udeco: the controller would write a roam down twice, from this and from the success after it */
	if (e->type == E_ASSOC) { sb_f(s, ",\"auth_algo\":\"%s\"}", a->sae ? "sae" : "open"); return; }
	if (e->rssi) sb_f(s, ",\"avg_rssi\":%d", e->rssi);
	if (e->type == E_LEAVE) { sb_f(s, "}"); return; }
	if (!run) run = rnd32() | 1;
	/* the controller tells attempts apart by their time: the number of the attempt goes into the microseconds */
	epoch -= t - a->start; sb_f(s, ",\"event_id\":\"%lx-%lx\",\"auth_ts\":%lld.%03d%03d", (unsigned long)run, (unsigned long)a->seq, epoch / 1000, (int)(epoch % 1000), (int)(a->seq % 1000)); if (a->rssi) sb_f(s, ",\"auth_rssi\":%d", a->rssi);
	int fail = e->type == E_BAD; unsigned long d = us(a->open, a->data);
	sb_f(s, ",\"assoc_delta\":%lu,\"wpa_auth_delta\":%lu,\"assoc_failures\":%d,\"auth_failures\":0,\"wpa_auth_failures\":%d,\"dns_responses\":%d", us(a->auth, a->assoc), us(a->assoc, a->open), a->assoc_bad, fail && !a->wpa_bad && !a->assoc_bad ? 1 : a->wpa_bad, a->dnsr);
	if (fail) { sb_f(s, ",\"ip_delta\":0,\"traffic_delta\":0,\"ip_failures\":0,\"traffic_failures\":0,\"dns_timeouts\":0}"); return; }
	if (a->how) sb_f(s, ",\"ip_assign_type\":\"%s\"", a->how == 1 ? "dhcp" : "static");
	sb_f(s, ",\"ip_delta\":%lu,\"ip_failures\":%d,\"traffic_delta\":%lu,\"traffic_failures\":%d,\"dns_timeouts\":%d", a->how == 1 ? us(a->open, a->ip) : 0, a->naks + !a->how, a->data && !d ? 1 : d, !a->data, e->slow);       /* 1: within the same millisecond, still something */
	if (a->dnsq) sb_f(s, ",\"dns_resp_seen\":\"%s\"", a->dnsr ? "yes" : "no");
	if (a->arpq || a->arpr) sb_f(s, ",\"arp_reply_gw_seen\":\"%s\"", a->arpr ? "yes" : "no");
	sb_f(s, "}");
}

/* ---- what its own packets tell ---- */
static void has_ip(struct client *c, const u8 *ip) { if (!(ip[0] | ip[1] | ip[2] | ip[3])) return; memcpy(c->ip, ip, 4); if (c->a.on && c->a.open && !c->a.how) c->a.how = 2; }
static void has_ip6(struct client *c, const u8 *ip)
{
	static const u8 z[16]; int i = 0; if (ip[0] == 255 || !memcmp(ip, z, 16)) return;
	while (i < c->nip6 && memcmp(c->ip6[i], ip, 16)) i++;
	if (i == c->nip6) { if (i < NIP6) c->nip6++; else i--; }        /* the latest one first; the one not heard for longest goes */
	memmove(c->ip6[1], c->ip6[0], i * 16); memcpy(c->ip6[0], ip, 16);
}
void w_ip6(const u8 a[16], char o[40])     /* RFC 5952 */
{
	int at = -1, len = 1; for (int i = 0; i < 8; i++) { int k = i; while (k < 8 && !a[2 * k] && !a[2 * k + 1]) k++; if (k - i > len) { at = i; len = k - i; } }
	for (int i = 0; i < 8; i++) { if (i == at) { o += sprintf(o, i ? ":" : "::"); i += len - 1; continue; } o += sprintf(o, "%x%s", (unsigned)g16(a + 2 * i), i < 7 ? ":" : ""); }
}
static const u8 *gate(const struct client *c) { return c->gw[0] ? c->gw : !c->vid && lease.ok && lease.gw[0] ? lease.gw : 0; }
static void dns(struct client *c, const u8 *d, u32 n, int out, int v6)
{
	struct att *a = &c->a; u32 id; int i, o = -1; if (n < 12 || d[2] >> 7 != out || !a->on || !a->open) return;
	id = g16(d) | v6 << 16 | 1u << 17; for (i = 0; i < 12 && c->dns[i].id != id; i++) if (!c->dns[i].id && o < 0) o = i;
	if (out) { if (i < 12) { c->dns[i].id = 0; if (a->dnsr < 9999) a->dnsr++; } return; }
	if (a->dnsq < 9999) a->dnsq++;
	if (i < 12) o = i;
	if (o >= 0) { c->dns[o].id = id; c->dns[o].at = now_ms(); }
}
static void dhcp(struct client *c, const u8 *d, u32 n, int out)
{
	int ty = 0, l = 0; const u8 *gw = 0, *nm = 0; struct att *a = &c->a; if (n < 244 || g16(d + 236) != 0x6382 || g16(d + 238) != 0x5363 || d[0] != 1 + out) return;
	for (const u8 *o = d + 240, *e = d + n; o < e && *o != 255;) { if (!*o) { o++; continue; } if (e - o < 2 || e - o - 2 < o[1]) break; if (*o == 53 && o[1] == 1) ty = o[2]; if (*o == 3 && o[1] >= 4) gw = o + 2; if (*o == 12) { nm = o + 2; l = o[1]; } o += 2 + o[1]; }
	if (!out) { if ((ty == 1 || ty == 3) && l && *nm) { if (l > 32) l = 32; memcpy(c->name, nm, l); c->name[l] = 0; } return; }
	if (ty == 6 && a->on && a->open && a->naks < 999) a->naks++;
	if (ty == 6) memset(c->ip, 0, 4);
	if (ty != 5 || !d[16]) return;
	memcpy(c->ip, d + 16, 4); if (gw) memcpy(c->gw, gw, 4);
	if (a->on && a->open && a->how != 1) { a->how = 1; a->ip = stamp(); }
}
static void look(struct client *c, const u8 *e, u32 n, int out)
{
	const u8 *p = e + 14, *l, *gw; u32 et = g16(e + 12), proto, h, m; int v6 = et == 0x86dd; struct att *a = &c->a; if (n < 42) return;
	if (et == 0x806) {
		int op = g16(p + 6); if (g16(p) != 1 || g16(p + 2) != 0x800 || g16(p + 4) != 0x604 || (op != 1 && op != 2)) return;
		gw = gate(c); if (out) { if (gw && op == 2 && !memcmp(p + 14, gw, 4)) a->arpr = 1; return; }
		if (memcmp(p + 8, c->mac, 6)) return;           /* speaks for somebody else */
		if (gw && op == 1 && !memcmp(p + 24, gw, 4)) a->arpq = 1;
		has_ip(c, p + 14); return;
	}
	if (v6) { h = 40; if (n < 62 || p[0] >> 4 != 6) return; proto = p[6]; }
	else { h = (p[0] & 15) * 4; if (et != 0x800 || p[0] >> 4 != 4 || h < 20 || g16(p + 6) & 0x3fff) return; proto = p[9]; if (!out && !c->ip[0] && p[12] != 127 && p[12] < 224) has_ip(c, p + 12); }       /* one that moved here from another access point asks nobody for anything */
	if (n < 14 + h + 8) return;
	l = p + h; m = n - 14 - h; u32 from = g16(l), to = g16(l + 2);
	if (proto == 58 && v6) { if (out || p[7] != 255) return; if (l[0] == 133 || (l[0] == 135 && memcmp(p + 8, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16))) has_ip6(c, p + 8); else if ((l[0] == 135 || l[0] == 136) && m >= 24) has_ip6(c, l + 8); return; }       /* asks others: its sender address; checks a new address or answers for one: that */
	if (proto == 6) { if (m >= 20 && out && from == 853 && (l[13] & 18) == 18) a->dot = 1; return; }
	if (proto != 17) return;
	if (!v6 && (to == 67 || to == 68)) { dhcp(c, l + 8, m - 8, out); return; }
	if ((out ? from : to) != 53) return;
	if (!out) { if (v6) has_ip6(c, p + 8); else has_ip(c, p + 12); }
	dns(c, l + 8, m - 8, out, v6);
}
void w_in(const struct sta *s, const u8 *e, u32 n)      /* the first packet of a visit and all that w_want() wants */
{
	struct client *c = get(s->mac); if (!c || !c->here || bss[s->bss].n.vid < 0) return;
	if (c->a.on && c->a.open && !c->a.data) c->a.data = stamp();
	look(c, e, n, 0); done(c);
}
void w_out(const u8 *e, u32 n, int vid)
{
	const u8 *m = e; u32 h = e[12] == 8 && !e[13] ? 14 + (e[14] & 15) * 4 : 0;
	if (h && e[23] == 17 && n >= h + 8 + 240 && !e[h + 2] && e[h + 3] == 68) m = e + h + 8 + 28; else if (e[0] & 1) return;       /* DHCP answers are often broadcasts: the client they are for stands inside */
	struct client *c = get(m); if (c && c->here && c->vid == vid) { look(c, e, n, 1); done(c); }
}
