/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "net.h"
#include "ap.h"
#include "app.h"
#include "accel.h"
#include "ssh.h"
#include <string.h>
#include <stdio.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
struct lease lease; struct netstat nst;
static u8 out[1514];
static u16 g16(const u8 *p) { return p[0] << 8 | p[1]; }
static u32 g32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void p16(u8 *p, u32 v) { p[0] = v >> 8; p[1] = v; }
static void p32(u8 *p, u32 v) { p16(p, v >> 16); p16(p + 2, v); }
static u32 sum(const u8 *p, u32 n, u32 s) { return s + csum_words(p, n); }
static u16 fold(u32 s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s; }
int wan_air, lan_wire; const u8 hot_ip[4] = { 192, 168, 222, 1 }; static int hot;        /* hot: talking to a client of the set-up hotspot */
/* Every name asked for on the hotspot leads to this one. Android takes a private address as an answer for "no internet" and then never offers the page (NetworkMonitor, hasPrivateIpAddress); this is TEST-NET-3, nobody's. hot is 2 while talking under it */
static const u8 any_ip[4] = { 203, 0, 113, 1 };
static const u8 *me(void) { return hot == 2 ? any_ip : hot ? hot_ip : lease.ip; }
static u8 wmac[16][6]; static u32 wat[16];              /* devices on the wire, extender role */
static int on_wire(const u8 *m) { for (int i = 0; i < 16; i++) if (wat[i] && !memcmp(wmac[i], m, 6)) return 1; return 0; }
/* A bridged link (4 addresses) plus a cable into the same network is a ring. The cable stays shut at first, and a mark sent into it every
 * second must never come back from above. */
#define BRIDGED (wan_air && uplink.wds)
static u8 mark[6]; static int shut(void) { return BRIDGED && now_ms() - uplink.since < 4000; }
static void ring(void) { if (lan_wire) logf_("the cable leads to the same network as the wireless link: cable not used"); lan_wire = 0; }
static void tagged(const u8 *f, u32 n, int vid);
static u32 vlans[128]; static int asking;               /* VLANs heard from above; the one a question goes to */
int net_vlan_ok(int v) { return vlans[v >> 5 & 127] >> (v & 31) & 1; }
void net_vlan_reset(void) { memset(vlans, 0, sizeof vlans); }
static void cable(const u8 *f, u32 n) { nst.txb += n; nst.txp++; eth_send(f, n); }
static void wire_out(const u8 *f, u32 n) { if (lan_wire && !shut() && (f[0] & 1 || on_wire(f))) cable(f, n); }
static void to_wan(const u8 *f, u32 n)
{
	if (!wan_air) { cable(f, n); return; }
	static u8 b[1520]; if (uplink.st != UP_ON || n > sizeof b) return;
	if (uplink.wds) { up_send(f, n); return; }
	memcpy(b, f, n); mat_up(b, n, bss[UP].mac); up_send(b, n);
}
static void tx(u32 n)
{
	while (n < 60) out[n++] = 0;
	if (asking) { tagged(out, n, asking); return; }
	if (hot) { ap_send(out, n, 0, -1); return; }
	if (ap_send(out, n, 0, 0)) return;
	wire_out(out, n); if (out[0] & 1 || !lan_wire || !on_wire(out)) to_wan(out, n);
}
static void srv_in(const u8 *mac, const u8 *ip, const u8 *t, const u8 *d, u32 n);
static int zero(const u8 *ip) { return !g32(ip); }

/* ---- ARP ---- */
static struct { u8 ip[4], mac[6]; u32 at; } arpt[16];
static void arp_out(int op, const u8 *mac, const u8 *ip)
{
	memcpy(out, op == 1 ? (const u8 *)"\377\377\377\377\377\377" : mac, 6); memcpy(out + 6, my_mac, 6); p16(out + 12, 0x806);
	memcpy(out + 14, "\0\1\10\0\6\4\0", 7); out[21] = op;
	memcpy(out + 22, my_mac, 6); memcpy(out + 28, me(), 4); memcpy(out + 32, op == 1 ? (const u8 *)"\0\0\0\0\0\0" : mac, 6); memcpy(out + 38, ip, 4);
	tx(42);
}
static void arp_learn(const u8 *ip, const u8 *mac, int add)
{
	int o = 0;
	if (zero(ip) || mac[0] & 1) return;
	for (int i = 0; i < 16; i++) {
		if (arpt[i].at && !memcmp(arpt[i].ip, ip, 4)) { o = i; add = 1; break; }
		if (!arpt[i].at || (arpt[o].at && (int32_t)(arpt[i].at - arpt[o].at) < 0)) o = i;
	}
	if (!add) return;
	memcpy(arpt[o].ip, ip, 4); memcpy(arpt[o].mac, mac, 6); arpt[o].at = now_ms() | 1;
}
int arp_ip(const u8 mac[6], u8 ip[4]) { for (int i = 0; i < 16; i++) if (arpt[i].at && !memcmp(arpt[i].mac, mac, 6)) { memcpy(ip, arpt[i].ip, 4); return 1; } return 0; }
int arp_mac(const u8 ip[4], u8 mac[6]) { for (int i = 0; i < 16; i++) if (arpt[i].at && !memcmp(arpt[i].ip, ip, 4)) { memcpy(mac, arpt[i].mac, 6); return 1; } return 0; }
int net_behind(int i, u8 mac[6], u32 *age) { if (i >= 16) return -1; if (!wan_air || !wat[i] || (*age = (now_ms() | 1) - wat[i]) > 300000) return 0; memcpy(mac, wmac[i], 6); return 1; }
static const u8 *arp_find(const u8 *ip) { for (int i = 0; i < 16; i++) if (arpt[i].at && !memcmp(arpt[i].ip, ip, 4) && now_ms() - arpt[i].at < 120000) return arpt[i].mac; return 0; }
static const u8 *hop(const u8 *ip, u8 *h)       /* MAC of the next hop; asks and waits up to 2 s */
{
	int near = !((g32(ip) ^ g32(lease.ip)) & g32(lease.mask)); const u8 *m;
	memcpy(h, near ? ip : lease.gw, 4);
	if (zero(h)) return 0;
	for (int t = 0; t < 4 && !(wan_air && uplink.st != UP_ON); t++) {
		if ((m = arp_find(h))) return m;
		arp_out(1, 0, h);
		for (u32 t0 = now_ms(); now_ms() - t0 < 500 && !(m = arp_find(h));) idle();
		if (m) return m;
	}
	return 0;
}

/* ---- IP and UDP: payload is already at its place in out[] ---- */
static void ip_out(const u8 *mac, const u8 *src, const u8 *dst, u8 proto, u32 n)
{
	static u16 id; u8 *i = out + 14;
	memcpy(out, mac, 6); memcpy(out + 6, my_mac, 6); p16(out + 12, 0x800);
	memset(i, 0, 20); i[0] = 0x45; p16(i + 2, 20 + n); p16(i + 4, ++id); i[6] = 0x40; i[8] = 64; i[9] = proto;
	memcpy(i + 12, src, 4); memcpy(i + 16, dst, 4); p16(i + 10, fold(sum(i, 20, 0)));
	tx(34 + n);
}
static void udp_out(const u8 *src, u16 sp, u16 dp, u32 n)        /* always broadcast */
{
	static const u8 ff[6] = { 255, 255, 255, 255, 255, 255 }; u8 *u = out + 34;
	p16(u, sp); p16(u + 2, dp); p16(u + 4, 8 + n); p16(u + 6, 0);
	u16 c = fold(sum(u, 8 + n, sum(src, 4, sum(ff, 4, 17 + 8 + n)))); p16(u + 6, c ? c : 0xffff);
	ip_out(ff, src, ff, 17, 8 + n);
}
static void udp_to(const u8 *mac, const u8 *ip, u16 sp, u16 dp, u32 n)
{
	u8 *u = out + 34; p16(u, sp); p16(u + 2, dp); p16(u + 4, 8 + n); p16(u + 6, 0); ip_out(mac, me(), ip, 17, 8 + n);
}
void udp_broadcast(u16 port, const void *p, u32 n) { if (!lease.ok || n > 1400) return; memcpy(out + 42, p, n); udp_out(lease.ip, port, port, n); }

/* ---- LLDP: who is at the other end of the cable, and telling them who we are ---- */
static struct lldp lldp[NLLDP]; char lldp_about[80]; const char lldp_name[] = "RE200v5"; static u32 said;       /* said: when we last did, 0 = now */
const struct lldp *lldp_at(int i) { return lldp[i].life && now_ms() - lldp[i].at < lldp[i].life ? &lldp[i] : 0; }
static void lldp_id(const u8 *v, u32 l, int mac, int addr, char o[64])          /* kind and value as text; what is no text in hex */
{
	int odd = 0; if (*v == mac && l == 7) { snprintf(o, 64, "%02x:%02x:%02x:%02x:%02x:%02x", v[1], v[2], v[3], v[4], v[5], v[6]); return; }
	if (*v == addr && l == 6 && v[1] == 1) { snprintf(o, 64, "%d.%d.%d.%d", v[2], v[3], v[4], v[5]); return; }
	v++; l--; for (u32 i = 0; i < l; i++) odd |= v[i] < 32 || v[i] == 127;
	if (!odd) { if (l > 63) l = 63; memcpy(o, v, l); o[l] = 0; return; }
	for (u32 i = 0; i < l && i < 31; i++) snprintf(o + 2 * i, 3, "%02x", v[i]);
}
static void lldp_in(const u8 *f, u32 n)
{
	struct lldp x; int got = 0, k = -1; const u8 *p = f + 14, *e = f + n; memset(&x, 0, sizeof x); if (!memcmp(f + 6, my_mac, 6)) return;
	while (e - p >= 2 && *p > 1) {
		int ty = p[0] >> 1; u32 l = (p[0] & 1) << 8 | p[1]; const u8 *v = p + 2; if (l > (u32)(e - v) || (ty < 4 && l < 2)) return;
		p = v + l; if (ty < 4) got |= 1 << ty;
		if (ty == 1) { x.kind = *v; lldp_id(v, l, 4, 5, x.chassis); } else if (ty == 2) lldp_id(v, l, 3, 4, x.port); else if (ty == 3) x.life = g16(v) * 1000;
		else if (ty == 8 && l >= 6 && x.n < 4 && *v < l && ((v[0] == 5 && v[1] == 1) || (v[0] == 17 && v[1] == 2))) { x.ip[x.n][0] = v[0] - 1; memcpy(x.ip[x.n++] + 1, v + 2, v[0] - 1); }
	}
	if (got != 14) return;
	for (int i = 0; i < NLLDP; i++) if (lldp_at(i) && !strcmp(lldp[i].chassis, x.chassis) && !strcmp(lldp[i].port, x.port)) k = i;
	for (int i = 0; i < NLLDP && k < 0; i++) if (!lldp_at(i)) k = i;
	if (k >= 0) { x.at = now_ms(); lldp[k] = x; }           /* full: those already known stay. Life 0 is a good-bye */
}
static u8 *tlv(u8 *o, int ty, const void *v, u32 l) { p16(o, ty << 9 | l); memcpy(o + 2, v, l); return o + 2 + l; }
static void lldp_out(void)
{
	u8 v[12] = { 4 }, *o = out + 14; memcpy(out, "\1\200\302\0\0\16", 6); memcpy(out + 6, my_mac, 6); p16(out + 12, 0x88cc); memcpy(v + 1, my_mac, 6);
	o = tlv(o, 1, v, 7); o = tlv(o, 2, "\5eth0", 5); o = tlv(o, 3, "\0\170", 2); o = tlv(o, 4, "eth0", 4); o = tlv(o, 5, lldp_name, strlen(lldp_name)); o = tlv(o, 6, lldp_about, strlen(lldp_about));
	o = tlv(o, 7, "\0\14\0\14", 4);       /* bridge and access point */
	if (lease.ok) { memcpy(v, "\5\1\0\0\0\0\2\0\0\0\1\0", 12); memcpy(v + 2, lease.ip, 4); o = tlv(o, 8, v, 12); }
	o = tlv(o, 0, "", 0); while (o < out + 60) *o++ = 0;
	cable(out, o - out);
}

/* ---- path monitoring ---- */
struct path path; __attribute__((weak)) u32 now_us(void) { return now_ms() * 1000; } __attribute__((weak)) int link_full(void) { return 1; }          /* PC builds */
static void mean(int64_t *a, u32 v, u32 n) { *a += (((int64_t)v << 16) - *a) / (int64_t)(n < path.ema ? n : path.ema); }       /* the plain mean until there are enough samples */
static void probed(struct probe *p, int ok, u32 us)
{
	p->phase = 0; p->samples++; p->done = now_ms(); mean(&p->loss_m, ok ? 0 : 100000, p->samples);
	if (!ok) { if (p->lost < 3 && ++p->lost == 3) p->state = PATH_UNREACHABLE; return; }       /* a single lost echo is no outage */
	p->lost = 0; p->state = PATH_REACHABLE; if (p->answered++) { p->jit = us > p->lat ? us - p->lat : p->lat - us; mean(&p->jit_m, p->jit, p->answered - 1); }
	p->lat = us; mean(&p->lat_m, us, p->answered);
}
static void echo_in(const u8 *ip, const u8 *b, u32 n)
{
	u32 us = now_us(), k = path.size < 8 ? path.size : 8; if (n != 8u + path.size || fold(sum(b, n, 0))) return;
	for (struct probe *p = path.t; p < path.t + path.n; p++) if (p->phase == 2 && !memcmp(ip, p->ip, 4) && g16(b + 6) == p->seq && !memcmp(b + 8, p->key, k)) { probed(p, 1, us - p->us); return; }
}
static void echo_out(struct probe *p, const u8 *mac)
{
	u8 *b = out + 34; memset(b, 0, 8 + path.size); b[0] = 8; p16(b + 4, 0x5245); p16(b + 6, ++p->seq); p->key[0] = rnd32(); p->key[1] = rnd32(); memcpy(b + 8, p->key, path.size < 8 ? path.size : 8);
	p16(b + 2, fold(sum(b, 8 + path.size, 0))); p->phase = 2; p->us = now_us(); ip_out(mac, lease.ip, p->ip, 1, 8 + path.size);
}
static void path_tick(u32 t)
{
	for (struct probe *p = path.t; p < path.t + path.n; p++) {
		static const u8 none[4]; const u8 *ip = none, *m, *h; const struct lldp *l;
		if (p->type == PATH_GATEWAY) ip = lease.gw;
		if (p->type == PATH_UPLINK && !wan_air) for (int i = 0; i < NLLDP && zero(ip); i++) if ((l = lldp_at(i))) for (int k = 0; k < l->n && zero(ip); k++) if (l->ip[k][0] == 4) ip = l->ip[k] + 1;
		if (p->type != PATH_HOST && memcmp(ip, p->ip, 4)) { int ty = p->type; memset(p, 0, sizeof *p); p->type = ty; memcpy(p->ip, ip, 4); }         /* another device: from the start */
		if (!lease.ok || zero(p->ip) || (wan_air && band[uplink.g].away)) { p->phase = 0; continue; }          /* a radio that listens elsewhere hears no answer: that is no loss */
		if (p->phase && t - p->at >= path.timeout) probed(p, 0, 0);
		if (!p->phase && (!p->begun || t - p->at >= path.every * 1000u)) { p->begun = p->phase = 1; p->at = t; p->asked = t - 500; }
		if (p->phase != 1) continue;
		h = (g32(p->ip) ^ g32(lease.ip)) & g32(lease.mask) ? lease.gw : p->ip;
		if ((m = arp_find(h))) echo_out(p, m); else if (t - p->asked >= 500) { p->asked = t; arp_out(1, 0, h); }
	}
}

/* ---- DHCP ---- */
static struct { int st; u32 xid, at, wait, got, t1, life; u8 ip[4], srv[4]; u32 moved; } dh;      /* st: 0 asking, 1 offered, 2 have it, 3 renewing; moved: since when it is unsure that this is still the same network */
static void dhcp_out(int type)
{
	static const u8 none[4]; u8 *b = out + 42, *o = b + 240; int keep = dh.st >= 2;
	memset(b, 0, 300); b[0] = 1; b[1] = 1; b[2] = 6; p32(b + 4, dh.xid);
	if (keep) memcpy(b + 12, lease.ip, 4); else b[10] = 0x80;
	memcpy(b + 28, my_mac, 6); p32(b + 236, 0x63825363);
	*o++ = 53; *o++ = 1; *o++ = type;
	if (type == 3 && !keep) { *o++ = 50; *o++ = 4; memcpy(o, dh.ip, 4); o += 4; *o++ = 54; *o++ = 4; memcpy(o, dh.srv, 4); o += 4; }
	memcpy(o, "\74\4ubnt\14\7RE200v5\67\5\1\3\6\17\53", 22); o += 22;
	*o++ = 255;
	udp_out(keep ? lease.ip : none, 68, 67, o - b < 300 ? 300 : o - b);
}
void net_vlan_ask(int vid) { int s = dh.st; u32 x = dh.xid; dh.st = 0; dh.xid = rnd32(); asking = vid; dhcp_out(1); asking = 0; dh.st = s; dh.xid = x; }
void net_ask_parents(void) { udp_broadcast(10001, "\1\0\0\0", 4); }
static void dhcp_in(const u8 *b, u32 n)
{
	u8 type = 0, mask[4] = { 255, 255, 255, 0 }, gw[4] = { 0 }, srv[4] = { 0 }; const u8 *v43 = 0; u32 n43 = 0, life = 3600;
	if (n < 244 || b[0] != 2 || g32(b + 4) != dh.xid || memcmp(b + 28, my_mac, 6) || g32(b + 236) != 0x63825363) return;
	for (const u8 *o = b + 240, *e = b + n; o < e && *o != 255;) {
		if (!*o) { o++; continue; }
		if (e - o < 2 || e - o - 2 < o[1]) return;
		u32 l = o[1]; const u8 *v = o + 2;
		if (*o == 53 && l == 1) type = *v;
		if (*o == 1 && l == 4) memcpy(mask, v, 4);
		if (*o == 3 && l >= 4) memcpy(gw, v, 4);
		if (*o == 54 && l == 4) memcpy(srv, v, 4);
		if (*o == 51 && l == 4) life = g32(v);
		if (*o == 43) { v43 = v; n43 = l; }
		o += 2 + l;
	}
	if (type == 2 && dh.st == 0 && !zero(b + 16)) { memcpy(dh.ip, b + 16, 4); memcpy(dh.srv, srv, 4); dh.st = 1; dh.wait = 0; }
	else if (type == 5 && (dh.st == 1 || dh.st == 3) && !zero(b + 16)) {
		int fresh = !lease.ok || memcmp(lease.ip, b + 16, 4);
		memcpy(lease.ip, b + 16, 4); memcpy(lease.mask, mask, 4); memcpy(lease.gw, gw, 4); memcpy(lease.srv, srv, 4);
		lease.n43 = n43 > sizeof lease.opt43 ? 0 : n43; if (lease.n43) memcpy(lease.opt43, v43, n43);
		if (life < 60) life = 60;
		if (life > 2000000) life = 2000000;
		lease.ok = 1; dh.moved = 0; dh.st = 2; dh.got = now_ms(); dh.life = life * 1000; dh.t1 = life * 500; dh.wait = 2000;
		if (fresh) { logf_("address %d.%d.%d.%d, gateway %d.%d.%d.%d", b[16], b[17], b[18], b[19], gw[0], gw[1], gw[2], gw[3]); arp_out(1, 0, lease.ip); said = 0; }
	} else if (type == 6 && dh.st & 1) { memset(&lease, 0, sizeof lease); dh.st = 0; dh.wait = 1000; dh.at = now_ms(); }
}
static void srv_tick(void);
void net_timer(int link)
{
	static int was; static u32 marked; u32 t = now_ms(); srv_tick(); ssh_tick();
	if (lan_wire && t - marked > 1000) {
		marked = t; if (BRIDGED && uplink.st == UP_ON && link_up()) { u8 f[60] = { 255, 255, 255, 255, 255, 255 }; memcpy(mark, my_mac, 6); mark[0] = (mark[0] | 2) ^ 6 << 2; memcpy(f + 6, mark, 6); p16(f + 12, 0x88b5); eth_send(f, sizeof f); }
	}
	if (link && !was) { memset(lldp, 0, sizeof lldp); said = 0; if (dh.st >= 2) { dh.st = 2; dh.t1 = 0; dh.moved = t | 1; } dh.at = t; dh.wait = 300; if (dh.st == 1) dh.st = 0; }    /* plugged in again: maybe elsewhere */
	was = link;
	path_tick(t); if (!link) return;
	mat_tick();
	if (!wan_air && *lldp_about && (!said || t - said > 30000)) { said = t | 1; lldp_out(); }
	if (dh.st == 2 && t - dh.got >= dh.t1) { dh.st = 3; dh.xid = rnd32(); dh.wait = 0; }
	if (dh.st == 3 && (t - dh.got >= dh.life || (dh.moved && t - dh.moved > 8000))) {       /* many servers stay silent when asked for an address of another network */ logf_("address lost"); memset(&lease, 0, sizeof lease); dh.st = 0; dh.wait = 0; dh.moved = 0; }
	if (dh.st == 2 || t - dh.at < dh.wait) return;
	dh.at = t;
	if (dh.st == 1 && dh.wait >= 4000) { dh.st = 0; dh.wait = 0; }           /* the offer led nowhere */
	if (dh.st == 0) { dh.xid = rnd32(); dhcp_out(1); dh.wait = dh.wait < 2000 ? 2000 : dh.wait < 16000 ? dh.wait * 2 : 16000; }
	else { dhcp_out(3); dh.wait = dh.wait < 1000 ? 1000 : dh.st == 3 ? dh.moved ? 2000 : 30000 : dh.wait * 2; }
}

/* ---- TCP client ---- */
enum { CLOSED, SYN, OPEN };
static struct { int st, fin, reset, ackdue; u8 ip[4], mac[6]; u16 lp, rp; u32 una, nxt, top, rcv, wnd, iss, got, cap; u8 *in; u32 mss; } c;
#define MSS 1460
static u32 mss_of(const u8 *t)          /* from a SYN; smaller behind a tunnel or PPPoE */
{
	for (u32 h = (t[12] >> 4) * 4, o = 20; o + 4 <= h && t[o];) { if (t[o] == 1) { o++; continue; } if (t[o] == 2) { u32 v = g16(t + o + 2); return v > MSS ? MSS : v < 200 ? 200 : v; } if (t[o + 1] < 2) break; o += t[o + 1]; }
	return 536;
}
static void seg(int fl, const u8 *mac, const u8 *ip, u16 lp, u16 rp, u32 sq, u32 ak, u32 win, u32 n)     /* n data bytes already at out + 54 */
{
	u8 *t = out + 34; u32 h = 20;
	memset(t, 0, 20); p16(t, lp); p16(t + 2, rp); p32(t + 4, sq); p32(t + 8, ak); t[13] = fl; p16(t + 14, win);
	if (fl & 2) { memcpy(t + 20, "\2\4\5\264", 4); h = 24; }
	t[12] = h << 2;
	p16(t + 16, fold(sum(t, h + n, sum(me(), 4, sum(ip, 4, 6 + h + n)))));
	ip_out(mac, me(), ip, 6, h + n);
}
void net_seg(int fl, const u8 *mac, const u8 *ip, u16 lp, u16 rp, u32 sq, u32 ak, u32 win, const u8 *d, u32 n) { if (n) memcpy(out + 54, d, n); seg(fl, mac, ip, lp, rp, sq, ak, win, n); }
static u32 room(void) { u32 r = c.cap - c.got; return r > 8 * MSS ? 8 * MSS : r; }
static void c_seg(int fl, u32 sq, u32 n) { seg(fl, c.mac, c.ip, c.lp, c.rp, sq, fl & 16 ? c.rcv : 0, room(), n); c.ackdue = 0; }
/* ---- web server ---- */
static struct conn cn[NCONN];
static void s_seg(struct conn *k, int fl, u32 sq, u32 n) { int h = hot; hot = k->hot; seg(fl, k->mac, k->ip, 80, k->rp, sq, k->rcv, k->up ? 6 * MSS : sizeof k->small - k->got, n); hot = h; }
static void s_push(struct conn *k)
{
	u32 tot = k->hn + k->bn, end = k->iss + 1 + tot; u32 w = k->wnd < 6 * MSS ? k->wnd : 6 * MSS;
	while (k->st == 3 && k->nxt - k->una < w && (int32_t)(end - k->nxt) > 0) {
		u32 off = k->nxt - k->iss - 1, n = tot - off, i = 0; if (n > k->mss) n = k->mss;
		if (n > w - (k->nxt - k->una)) { if (k->nxt != k->una) break; n = w - (k->nxt - k->una); }
		for (; i < n && off + i < k->hn; i++) out[54 + i] = k->head[off + i];
		if (i < n) memcpy(out + 54 + i, k->body + off + i - k->hn, n - i);
		if (k->nxt == k->una) k->at = now_ms();
		int last = off + n == tot; s_seg(k, last ? 25 : 16, k->nxt, n); k->nxt += n + last; if ((int32_t)(k->nxt - k->top) > 0) k->top = k->nxt;
	}
}
static int taken;                       /* a new program is waiting to be written: its place in memory is not to be touched again */
static void s_end(struct conn *k) { k->st = 0; if (k->act == 2) taken = 1; if (k->act) web_sent(k); k->act = 0; }       /* also when the last ACK never came: what was promised is done */
static int s_whole(struct conn *k)      /* all of the request here? */
{
	k->in[k->got] = 0; char *e = strstr((char *)k->in, "\r\n\r\n"), *p; if (!e) return 0;
	u32 l = 0; *e = 0; if ((p = strcasestr((char *)k->in, "\r\ncontent-length:"))) for (p += 17; *p == ' ' || (*p >= '0' && *p <= '9'); p++) if (*p != ' ') l = l * 10 + *p - '0'; 
	*e = '\r'; e += 4; u32 h = e - (char *)k->in;
	if (!k->up && !strncmp((char *)k->in, "POST /update", 12)) {
		int busy = 0; for (int i = 0; i < NCONN; i++) busy |= cn[i].st && cn[i].up;
		u32 cap; u8 *b = board_big(&cap); if (!busy && !taken && l + h < cap && l < cap) { memcpy(b, k->in, k->got + 1); k->in = b; k->cap = cap; k->up = 1; return s_whole(k); }
	}
	if (l > k->cap - 1 - h) return -1;
	if (k->got < h + l) return 0;
	k->bn = 0; k->hn = 0; web_request(k, (char *)k->in + h, l); return 1;
}
static void srv_in(const u8 *mac, const u8 *ip, const u8 *t, const u8 *d, u32 n)
{
	struct conn *k = 0; int fl = t[13]; u32 sq = g32(t + 4), ak = g32(t + 8); u16 rp = g16(t);
	for (int i = 0; i < NCONN; i++) if (cn[i].st && cn[i].rp == rp && !memcmp(cn[i].ip, ip, 4) && cn[i].hot == hot) k = &cn[i];
	if (fl & 4) { if (k && sq == k->rcv) s_end(k); return; }
	if (fl & 2) {
		if (fl & 16) return;
		if (!k) { struct conn *o = 0; for (int i = 0; i < NCONN; i++) { if (!cn[i].st) { k = &cn[i]; break; } if (!cn[i].up && (!o || (int32_t)(cn[i].at - o->at) < 0)) o = &cn[i]; } if (!k && o && now_ms() - o->at > 3000) k = o; if (!k) return; }
		else if (k->st != 1) return;
		s_end(k); memset(k, 0, (char *)k->text - (char *)k); memcpy(k->mac, mac, 6); memcpy(k->ip, ip, 4); k->rp = rp; k->hot = hot; k->st = 1; k->rcv = sq + 1; k->in = (u8 *)k->small; k->cap = sizeof k->small;
		k->iss = rnd32(); k->una = k->iss; k->nxt = k->iss + 1; k->wnd = g16(t + 14); k->at = now_ms(); k->rto = 400; k->born = k->at; k->top = k->nxt; k->mss = mss_of(t); s_seg(k, 18, k->iss, 0); return;
	}
	if (!k) { if (!(fl & 4)) seg(20, mac, ip, 80, rp, fl & 16 ? ak : 0, sq + n + (fl & 1), 0, 0); return; }
	if (fl & 16 && ak - k->una <= k->top - k->una) { if (ak != k->una) { if (ak - k->una > k->nxt - k->una) k->nxt = ak; k->una = ak; k->at = now_ms(); k->tries = 0; k->rto = 400; } k->wnd = g16(t + 14); if (k->st == 1 && ak == k->iss + 1) k->st = 2; }
	if (k->st == 2 && (n || fl & 1)) {
		u32 skip = k->rcv - sq;
		if (skip < n && n - skip <= k->cap - 1 - k->got) {
			memcpy(k->in + k->got, d + skip, n - skip); k->got += n - skip; k->rcv += n - skip; k->at = now_ms();
			int w = s_whole(k); if (w < 0) { s_seg(k, 20, k->nxt, 0); k->st = 0; return; }
			if (w) { k->st = 3; if (fl & 1) k->rcv++; s_push(k); return; }
		} else if (skip < n) { s_seg(k, 20, k->nxt, 0); k->st = 0; return; }
		s_seg(k, 16, k->nxt, 0); if (fl & 1 && skip <= n) k->st = 0;
	} else if (k->st == 3) {
		if (k->una == k->iss + 2 + k->hn + k->bn) { k->st = 4; if (k->act == 2) taken = 1; web_sent(k); k->act = 0; }
		else s_push(k);
	}
	if (k->st >= 3 && fl & 1 && sq + n == k->rcv) k->rcv++;
	if (k->st >= 3 && fl & 1) s_seg(k, 16, k->nxt, 0);
	if (k->st == 4) k->st = 0;
}
static void srv_tick(void)
{
	u32 t = now_ms();
	for (struct conn *k = cn; k < cn + NCONN; k++) {
		if (!k->st) continue;
		if (k->st == 2) { if (t - k->at > 15000 || t - k->born > 180000) k->st = 0; continue; }          /* nobody holds a place for ever */
		if (t - k->at < k->rto) continue;
		if (++k->tries > 7) { s_end(k); continue; }
		k->at = t; if (k->rto < 3000) k->rto *= 2;
		if (k->st == 1) s_seg(k, 18, k->iss, 0); else { k->nxt = k->una; if (k->una == k->iss + 1 + k->hn + k->bn) { s_seg(k, 17, k->una, 0); k->nxt++; } else if (k->wnd) s_push(k); else s_seg(k, 16, k->una - 1, 0); }       /* no room there: ask */
	}
}
/* ---- set-up hotspot: addresses for its clients, every name leads to us ---- */
static void hot_dhcp(const u8 *f, const u8 *q, u32 n)
{
	u8 ty = 0, x[34]; const u8 *want = q + 12; const struct sta *s = 0; if (n < 244 || q[0] != 1 || g32(q + 236) != 0x63825363) return;
	for (const u8 *o = q + 240, *e = q + n; o < e && *o != 255;) { if (!*o) { o++; continue; } if (e - o < 2 || e - o - 2 < o[1]) return; if (*o == 53 && o[1] == 1) ty = o[2]; if (*o == 50 && o[1] == 4) want = o + 2; o += 2 + o[1]; }
	for (int i = 0; i < NSTA; i++) if (sta[i].used && !memcmp(sta[i].mac, f + 6, 6)) s = &sta[i];
	if (!s || (ty != 1 && ty != 3)) return;
	int no = ty == 3 && !zero(want) && (memcmp(want, hot_ip, 3) || want[3] != 10 + (s - sta));        /* remembers an address from elsewhere or from its last visit */
	memcpy(x, q, 34); u8 *b = out + 42, *o = b + 240; memset(b, 0, 300); b[0] = 2; b[1] = 1; b[2] = 6; memcpy(b + 4, x + 4, 4); memcpy(b + 10, x + 10, 2); memcpy(b + 16, hot_ip, 3); b[19] = 10 + (s - sta); memcpy(b + 20, hot_ip, 4); memcpy(b + 28, x + 28, 6);
	p32(b + 236, 0x63825363); memcpy(o, "\65\1\2\1\4\377\377\377\0\63\4\0\0\0\170", 15); o[2] = ty == 1 ? 2 : no ? 6 : 5; if (no) memset(b + 16, 0, 4); o += 15;
	for (int i = 0; i < 3; i++) { *o++ = (u8[]){ 54, 3, 6 }[i]; *o++ = 4; memcpy(o, hot_ip, 4); o += 4; }
	*o++ = 255; udp_out(hot_ip, 67, 68, 300);
}
static void hot_dns(const u8 *f, const u8 *q, u32 n)
{
	u8 mac[6], ip[4]; u32 e = 12; u16 sp = g16(f + 34); if (n < 17 || n > 300 || q[2] & 0x80 || g16(q + 4) != 1) return;
	while (e < n && q[e]) e += q[e] + 1;
	e += 5; if (e > n) return;
	int a = g16(q + e - 4) == 1; memcpy(mac, f + 6, 6); memcpy(ip, f + 26, 4); u8 *o = out + 42; memmove(o, q, e); o[2] = 0x84; o[3] = 0; p16(o + 6, a); p32(o + 8, 0);
	if (a) { memcpy(o + e, "\300\14\0\1\0\1\0\0\0\5\0\4", 12); memcpy(o + e + 12, any_ip, 4); e += 16; }
	udp_to(mac, ip, 53, sp, e);
}
static void tcp_in(const u8 *mac, const u8 *ip, const u8 *t, u32 n)
{
	u32 h = (t[12] >> 4) * 4, sq = g32(t + 4), ak = g32(t + 8); int fl = t[13];
	if (n < 20 || h < 20 || h > n || fold(sum(t, n, sum(ip, 4, sum(me(), 4, 6 + n))))) return;
	const u8 *d = t + h; n -= h;
	if (g16(t + 2) == 80) { srv_in(mac, ip, t, d, n); return; }
	if (g16(t + 2) == 22 && !hot) { ssh_in(mac, ip, t, d, n); return; }
	if (hot || c.st == CLOSED || memcmp(ip, c.ip, 4) || g16(t) != c.rp || g16(t + 2) != c.lp) {
		if (!(fl & 4)) seg(20, mac, ip, g16(t + 2), g16(t), fl & 16 ? ak : 0, sq + n + !!(fl & 2) + !!(fl & 1), 0, 0);      /* nothing here: refuse */
		return;
	}
	if (fl & 4) { if (c.st == SYN ? (fl & 16) && ak == c.nxt : sq - c.rcv <= room()) c.reset = 1; return; }
	if (c.st == SYN) {
		if ((fl & 18) != 18 || ak != c.nxt) return;
		c.rcv = sq + 1; c.una = ak; c.wnd = g16(t + 14); c.mss = mss_of(t); c.st = OPEN; c.ackdue = 1; return;
	}
	if (fl & 2) { c.ackdue = 1; return; }
	if (fl & 16) { if (ak - c.una <= c.top - c.una) { if (ak - c.una > c.nxt - c.una) c.nxt = ak; c.una = ak; c.wnd = g16(t + 14); } }
	if (!n && !(fl & 1)) return;
	c.ackdue = 1;
	u32 skip = c.rcv - sq;                  /* part we already have */
	if (skip > n || (skip == n && !(fl & 1)) || c.fin) return;
	d += skip; n -= skip;
	if (n > c.cap - c.got) return;
	memcpy(c.in + c.got, d, n); c.got += n; c.rcv += n;
	if (fl & 1) { c.rcv++; c.fin = 1; }
}
long tcp_talk(const u8 ip[4], u16 port, const void *head, u32 hn, const void *body, u32 bn, u8 *in, u32 cap, int (*full)(u8 *, u32), u32 timeout)
{
	static u16 lp; u8 h[4]; const u8 *m; u32 tot = hn + bn, t0 = now_ms(), last, rto = 400, seen = 0, mark; long r = -1; int tries = 0;
	if (!lease.ok || !(m = hop(ip, h))) return -1;
	if (!lp) lp = rnd32();
	memset(&c, 0, sizeof c); memcpy(c.ip, ip, 4); memcpy(c.mac, m, 6); c.rp = port; c.lp = 49152 + (lp++ & 16383); c.in = in; c.cap = cap;
	c.iss = rnd32(); c.una = c.iss; c.nxt = c.top = c.iss + 1; c.st = SYN; c_seg(2, c.iss, 0); last = now_ms();
	mark = c.una;
	while (now_ms() - t0 < timeout && !c.reset && !(wan_air && uplink.st != UP_ON)) {
		idle();
		if (c.st == SYN) { if (now_ms() - last > rto) { if (++tries > 4) break; rto *= 2; c_seg(2, c.iss, 0); last = now_ms(); } continue; }
		if (c.una != mark) { mark = c.una; last = now_ms(); rto = 400; tries = 0; }
		u32 end = c.iss + 1 + tot;
		if (c.una != c.nxt && now_ms() - last > rto) { if (++tries > 7) break; rto = rto < 3000 ? rto * 2 : rto; c.nxt = c.una; last = now_ms(); }     /* go back and send again */
		while (c.nxt != end && c.nxt - c.una < (c.wnd < 6 * MSS ? c.wnd : 6 * MSS)) {
			u32 off = c.nxt - c.iss - 1, n = tot - off, w = c.wnd - (c.nxt - c.una), k = 0;
			if (n > c.mss) n = c.mss;
			if (n > w) { if (c.nxt != c.una) break; n = w; }
			for (; k < n && off + k < hn; k++) out[54 + k] = ((const u8 *)head)[off + k];
			if (k < n) memcpy(out + 54 + k, (const u8 *)body + off + k - hn, n - k);
			if (c.nxt == c.una) last = now_ms();
			c_seg(off + n == tot ? 24 : 16, c.nxt, n); c.nxt += n; if ((int32_t)(c.nxt - c.top) > 0) c.top = c.nxt;
		}
		if (!c.wnd && c.nxt == c.una && c.nxt != end && now_ms() - last > 1000) { c_seg(16, c.nxt - 1, 0); last = now_ms(); }  /* window closed: ask */
		if (c.ackdue) c_seg(16, c.nxt, 0);
		if (c.got != seen) { seen = c.got; if (full(in, c.got)) { r = c.got; break; } }
		if (c.fin || c.got == cap) { r = c.got; break; }
	}
	if (c.reset && c.got) r = c.got;
	if (c.st == OPEN && !c.reset) c_seg(c.una == c.iss + 1 + tot ? 17 : 20, c.nxt, 0);
	c.st = CLOSED;                          /* late segments are answered with a reset */
	return r;
}

static void for_us(const u8 *f, u32 n)
{
	const u8 *i = f + 14; static const u8 ff[4] = { 255, 255, 255, 255 };
	if (n < 42 || !memcmp(f + 6, my_mac, 6)) return;
	if (g16(f + 12) == 0x806) {
		if (g16(i) != 1 || g16(i + 2) != 0x800 || !(hot || lease.ok)) return;
		int mine = !memcmp(i + 24, me(), 4), op = g16(i + 6); u8 m[6], a[4];
		memcpy(m, i + 8, 6); memcpy(a, i + 14, 4); if (!hot || !memcmp(a, hot_ip, 3)) arp_learn(a, m, mine);           /* a stranger on the hotspot must not take over the gateway's place */
		if (mine && op == 1) arp_out(2, m, a);
		return;
	}
	u32 tot = g16(i + 2);
	if (g16(f + 12) != 0x800 || i[0] != 0x45 || tot < 28 || tot > n - 14 || fold(sum(i, 20, 0)) || g16(i + 6) & 0x3fff) return;
	const u8 *p = i + 20; n = tot - 20;
	if (i[9] == 17) {
		u32 l = g16(p + 4); if (l < 8 || l > n) return;
		if (g16(p + 6) && fold(sum(p, l, sum(i + 12, 8, 17 + l)))) return;
		if (hot) { if (g16(p + 2) == 67) hot_dhcp(f, p + 8, l - 8); else if (g16(p + 2) == 53 && !memcmp(i + 16, hot_ip, 4)) hot_dns(f, p + 8, l - 8); }
		else if (g16(p + 2) == 68 && g16(p) == 67) dhcp_in(p + 8, l - 8);
		return;
	}
	if (hot && !memcmp(i + 16, any_ip, 4)) hot = 2;        /* the caller resets it */
	if (!(hot || lease.ok) || memcmp(i + 16, me(), 4) || !memcmp(i + 12, ff, 4)) return;
	if (i[9] == 1 && p[0] == 8 && n <= 1480) {
		u8 a[4], m[6]; memcpy(a, i + 12, 4); memcpy(m, f + 6, 6);
		memcpy(out + 34, p, n); out[34] = 0; p16(out + 36, 0); p16(out + 36, fold(sum(out + 34, n, 0)));
		ip_out(m, me(), a, 1, n);
	} else if (i[9] == 1 && !p[0] && !hot) echo_in(i + 12, p, n);
	else if (i[9] == 6 && n >= 20) tcp_in(f + 6, i + 12, p, n);
}
/* ---- the bridge: home network (wire or air), clients, and this program itself ---- */
void net_role(int air, int lan)
{
	lan_wire = lan; memset(wat, 0, sizeof wat); if (air == wan_air) return;
	wan_air = air; memset(&lease, 0, sizeof lease); memset(arpt, 0, sizeof arpt); memset(&dh, 0, sizeof dh); dh.at = now_ms(); dh.wait = 500; memset(lldp, 0, sizeof lldp); said = 0;
}
static void tagged(const u8 *f, u32 n, int vid) { static u8 b[1520]; if (n > sizeof b - 4) return; memcpy(b, f, 12); p16(b + 12, 0x8100); p16(b + 14, vid); memcpy(b + 16, f + 12, n - 12); if (!wan_air) cable(b, n + 4); else if (uplink.wds) up_send(b, n + 4); }
static u8 *untag(const u8 *f, u32 *n, int up)   /* a frame with only a priority comes back as an ordinary one */
{
	static u8 b[1520]; if (*n < 18 || *n > sizeof b + 4) return 0;
	int vid = g16(f + 14) & 4095; if (vid && wan_air && !up) return 0;
	if (vid && up) vlans[vid >> 5] |= 1u << (vid & 31);
	memcpy(b, f, 12); memcpy(b + 12, f + 16, *n - 16); *n -= 4; if (!vid) return g16(b + 12) == 0x8100 ? 0 : b;
	ap_send(b, *n, 0, vid); return 0;
}
void net_input(const u8 *f, u32 n)      /* from the wire */
{
	if (n < 14) return;
	nst.rxb += n; nst.rxp++;
	if (f[0] & 1) { nst.rxm++; if (g16(f + 12) == 0x88cc) { if (!wan_air) lldp_in(f, n); return; } }      /* meant for the next device only: no bridge passes it on */
	if (g16(f + 12) == 0x8100 && !(f = untag(f, &n, 0))) return;
	if (!wan_air) { if (f[0] & 1) { ap_moved(f + 6, 0); app_heard(f + 6); } if (memcmp(f, my_mac, 6)) ap_send(f, n, 0, 0); if (f[0] & 1 || !memcmp(f, my_mac, 6)) for_us(f, n); return; }
	if (!lan_wire || f[6] & 1) return;
	const u8 *g = lease.ok ? arp_find(lease.gw) : 0;
	if ((g && !memcmp(g, f + 6, 6) && !on_wire(g)) || !memcmp(f + 6, bss[UP].mac, 6) || (BRIDGED && !memcmp(f + 6, my_mac, 6))) { ring(); return; }
	if (shut()) return;
	{ int o = 0; for (int i = 0; i < 16; i++) { if (wat[i] && !memcmp(wmac[i], f + 6, 6)) { o = i; break; } if (!wat[i] || (wat[o] && (int32_t)(wat[i] - wat[o]) < 0)) o = i; } memcpy(wmac[o], f + 6, 6); wat[o] = now_ms() | 1; }
	if (!memcmp(f, my_mac, 6)) { for_us(f, n); return; }
	if (ap_send(f, n, 0, 0)) return;
	if (f[0] & 1) for_us(f, n);
	if (f[0] & 1 || !on_wire(f)) to_wan(f, n);
}
void air_to_wire(const u8 *f, u32 n, const struct sta *s)       /* from a client, not for another client */
{
	int vid = bss[s->bss].n.vid; if (f[0] & 1 && n >= 14 && g16(f + 12) == 0x88cc) return;           /* the switch would take the client for its neighbour */
	if (vid < 0) { if (f[0] & 1 || !memcmp(f, my_mac, 6)) { hot = 1; for_us(f, n); hot = 0; } return; }
	if (vid) { tagged(f, n, vid); return; }
	if (memcmp(f, my_mac, 6)) { wire_out(f, n); if (f[0] & 1 || !lan_wire || !on_wire(f)) to_wan(f, n); if (!(f[0] & 1)) return; }
	for_us(f, n);
}
/* A client has joined: a broadcast with its address, as other access points send it (802.11F, "layer 2 update"). Switches learn the way, and the
 * access point it came from forgets it; one that does not refuses a client with protected management frames when it comes back. Not where clients go up under our address, see mat.c */
void net_arrived(const struct sta *s)
{
	u8 f[60] = { 255, 255, 255, 255, 255, 255 }; if (bss[s->bss].n.vid < 0 || (wan_air && (!uplink.wds || uplink.st != UP_ON))) return;
	memcpy(f + 6, s->mac, 6); f[13] = 6; f[15] = 1; f[16] = 0xaf; f[17] = 0x81; f[18] = 1; air_to_wire(f, sizeof f, s);
}
void from_up(u8 *f, u32 n)
{
	if (!wan_air) return;
	if (uplink.wds) {
		if (!memcmp(f + 6, mark, 6) || !memcmp(f + 6, my_mac, 6)) { ring(); return; }
		if (g16(f + 12) == 0x8100 && !(f = untag(f, &n, 1))) return;
	} else if (!mat_down(f, n)) return;
	if (f[0] & 1 || !memcmp(f, my_mac, 6)) app_heard(f + 6);
	if (f[0] & 1) ap_moved(f + 6, !uplink.wds);
	if (!memcmp(f, my_mac, 6)) { for_us(f, n); return; }
	if (ap_send(f, n, 0, 0)) return;
	wire_out(f, n); if (f[0] & 1) for_us(f, n);
}
