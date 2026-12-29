/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "ap.h"
#include "net.h"
#include "app.h"
#include "wifi5.h"
#include "tkip.h"
#include "sae.h"
#include "accel.h"
#include "watch.h"
#include "../agent/proto.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
struct sta sta[NSTA + 1]; struct bss bss[UP + 1]; struct sta *const up = &sta[NSTA]; struct uplink uplink; struct cnt tally[UP + 1]; uint32_t air_tx[NBAND], air_rx[NBAND];
#define WCID(s) ((int)((s) - sta) + 1)
#define DRV(b) (&drv[band_of(b)])
/* running average over n frames, kept in 1/64 dB: in whole ones it stopped up to n - 1 dB above a signal that got weaker */
static void signal(struct sta *s, int rssi, int n) { if (!s->cls || !s->fine) s->fine = rssi * 64; else s->fine += (rssi * 64 - s->fine) / n; s->rssi = (s->fine - 32) / 64; }
static int away_of(int b) { return band[band_of(b)].away; }
static int num(int b) { return b == UP ? 4 : b % NBSS; }                /* as the driver counts */
#define GRP(b) (126 - num(b))           /* a network's place in the radio's table, for broadcasts */
static const u8 bcast[6] = { 255, 255, 255, 255, 255, 255 };
/* What proves the password (AKM): 2 = WPA2 key, SHA-1; 6 = WPA2 key, SHA-256 (only as a station); 8 = WPA3, SAE.
 * Capabilities: 0x80 = can protect management frames (PMF), 0x40 = insists on it. */
#define PMF_CAN 0x80
#define PMF_MUST 0x40
static struct sae_net snet[UP + 1];
static struct pmksa { u8 mac[6], b; u32 at; u8 pmk[32], id[16]; } pmks[NSTA + 8];       /* results of SAE, good for coming back without it. More than clients: a running handshake never loses its key */
#define PMK_LIFE 43200000u
static u32 stamp(void) { u32 t = now_ms(); return t - !t; }     /* never 0, which stands for "none", and never ahead of the clock */
static u32 rsne(u8 *o, int group, int a1, int a2, int caps, const u8 *id)       /* security element; group: 4 AES, 2 TKIP; a2 0 = one AKM */
{
	static const u8 h[] = { 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2 }; u32 n = 20;
	o[0] = 48; memcpy(o + 2, h, 18); o[7] = group; o[19] = a1; if (a2) { o[14] = 2; memcpy(o + 20, h + 14, 3); o[23] = a2; n = 24; }
	o[n++] = caps; o[n++] = 0; if (id || caps) { o[n++] = !!id; o[n++] = 0; if (id) { memcpy(o + n, id, 16); n += 16; } }
	if (caps) { memcpy(o + n, "\0\x0f\xac\6", 4); n += 4; }        /* broadcast management frames: BIP */
	o[1] = n - 2; return n;
}
static const u8 rsnx[] = { 244, 1, 0x20 };      /* we know hash to element */
static u32 our_rsn(int b, u8 *o)                /* what network b offers; the same bytes in beacon and message 3 */
{
	const struct apnet *a = &bss[b].n; u32 n = rsne(o, 4, a->sae == 2 ? 8 : 2, a->sae == 1 ? 8 : 0, (a->pmf ? PMF_CAN : 0) | (a->pmf == 2 ? PMF_MUST : 0), 0);
	if (a->sae) { memcpy(o + n, rsnx, sizeof rsnx); n += sizeof rsnx; }
	return n;
}

/* ---- SHA-1, HMAC, key derivation ---- */
struct sha { u32 h[5], n; u8 b[64]; };
static u32 rol(u32 v, int n) { return v << n | v >> (32 - n); }
static void sha_block(u32 *h, const u8 *p)
{
	u32 w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
	for (int i = 0; i < 16; i++) w[i] = (u32)p[4 * i] << 24 | p[4 * i + 1] << 16 | p[4 * i + 2] << 8 | p[4 * i + 3];
	for (int i = 16; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	for (int i = 0; i < 80; i++) {
		u32 f = i < 20 ? ((b & c) | (~b & d)) + 0x5a827999 : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1 : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc : (b ^ c ^ d) + 0xca62c1d6;
		f += rol(a, 5) + e + w[i]; e = d; d = c; c = rol(b, 30); b = a; a = f;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}
static void sha_init(struct sha *s) { static const u32 i[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 }; memcpy(s->h, i, 20); s->n = 0; }
static void sha_add(struct sha *s, const u8 *p, u32 n) { while (n--) { s->b[s->n++ & 63] = *p++; if (!(s->n & 63)) sha_block(s->h, s->b); } }
static void sha_end(struct sha *s, u8 *o)
{
	u32 bits = s->n * 8; u8 z = 0x80; sha_add(s, &z, 1); z = 0; while ((s->n & 63) != 56) sha_add(s, &z, 1);
	u8 l[8] = { 0, 0, 0, 0, bits >> 24, bits >> 16, bits >> 8, bits }; sha_add(s, l, 8);
	for (int i = 0; i < 20; i++) o[i] = s->h[i / 4] >> (24 - 8 * (i & 3));
}
struct hmac { struct sha i, o; };
static void hm_key(struct hmac *h, const u8 *k, u32 kn)
{
	u8 b[64] = { 0 }; memcpy(b, k, kn > 64 ? 64 : kn);      /* all keys used here are 64 bytes or less */
	for (int i = 0; i < 64; i++) b[i] ^= 0x36;
	sha_init(&h->i); sha_add(&h->i, b, 64);
	for (int i = 0; i < 64; i++) b[i] ^= 0x36 ^ 0x5c;
	sha_init(&h->o); sha_add(&h->o, b, 64);
}
static void hm_do(const struct hmac *h, const u8 *d, u32 n, const u8 *d2, u32 n2, u8 *o) { struct sha s = h->i; sha_add(&s, d, n); if (n2) sha_add(&s, d2, n2); sha_end(&s, o); s = h->o; sha_add(&s, o, 20); sha_end(&s, o); }
void hmac_sha1(const u8 *k, u32 kn, const u8 *d, u32 n, u8 out[20]) { struct hmac h; hm_key(&h, k, kn); hm_do(&h, d, n, 0, 0, out); }
void pbkdf2(const char *pass, const u8 *salt, u32 sn, u8 pmk[32])
{
	struct hmac h; hm_key(&h, (const u8 *)pass, strlen(pass));
	for (int b = 1; b <= 2; b++) {
		u8 u[20], t[20], c[4] = { 0, 0, 0, b }; hm_do(&h, salt, sn, c, 4, u); memcpy(t, u, 20);
		for (int i = 1; i < 4096; i++) { hm_do(&h, u, 20, 0, 0, u); for (int k = 0; k < 20; k++) t[k] ^= u[k]; }
		memcpy(pmk + 20 * (b - 1), t, b == 1 ? 20 : 12); idle();
	}
}
static void rnd(u8 *p, int n) { while (n > 0) { u32 v = rnd32(); memcpy(p, &v, n < 4 ? n : 4); p += 4; n -= 4; } }
/* RFC 3394; n = blocks of 8 */
static void wrap(const u8 *kek, const u8 *in, int n, u8 *o)
{
	u8 a[16], b[16]; memset(a, 0xa6, 8); memmove(o + 8, in, 8 * n);
	for (int j = 0, t = 1; j < 6; j++) for (int i = 1; i <= n; i++, t++) { memcpy(a + 8, o + 8 * i, 8); aes_block(kek, a, b); memcpy(a, b, 8); a[7] ^= t; memcpy(o + 8 * i, b + 8, 8); }
	memcpy(o, a, 8);
}

/* ---- packets waiting for sleeping clients ---- */
static struct pkt pool[512], *freep; static int pooled;
static struct pkt *pk_new(const u8 *f, u32 n)
{
	if (!pooled) { for (u32 i = 0; i < sizeof pool / sizeof *pool; i++) { pool[i].next = freep; freep = &pool[i]; } pooled = 1; }
	struct pkt *p = freep; if (!p || n > sizeof p->b) return 0;
	freep = p->next; p->next = 0; p->n = n; memcpy(p->b, f, n); return p;
}
static void pk_free(struct pkt *p) { p->next = freep; freep = p; }
static void push(struct pkt **q, struct pkt *p) { while (*q) q = &(*q)->next; *q = p; }
static struct pkt *pop(struct pkt **q) { struct pkt *p = *q; if (p) *q = p->next; return p; }

/* ---- sending ---- */
static void put_pn(u8 *p, u64 v) { for (int i = 0; i < 6; i++) p[i] = v >> 8 * i; }
static struct sta *find(const u8 *mac) { for (int i = 0; i < NSTA; i++) if (sta[i].used && !memcmp(sta[i].mac, mac, 6)) return &sta[i]; return 0; }
/* AES-CCM by software, both ways, for what the radio's key table does not cover: management frames, and broadcasts from above. f: header of
 * h bytes, pn: number, highest byte first; l bytes from c to o, which may be the same place; t: check value */
static void ccm(const u8 *w, const u8 *f, u32 h, const u8 *pn, int open, const u8 *c, u32 l, u8 *o, u8 *t)
{
	u8 a[16] = { 0x59 }, s[16], x[16]; int m = !(f[0] & 0x0c), q = h == 26 ? f[24] & 15 : 0;
	a[1] = m ? 0x10 : q; memcpy(a + 2, f + 10, 6); memcpy(a + 8, pn, 6); a[14] = l >> 8; a[15] = l; aes_enc(w, a, x);
	u8 ad[32] = { 0, h == 26 ? 24 : 22, f[0] & (m ? 0xff : 0x8f), (f[1] & 0xc7) | 0x40 }; memcpy(ad + 4, f + 4, 18); ad[22] = f[22] & 15; ad[24] = q;
	for (int b = 0; b < 32; b += 16) { for (int i = 0; i < 16; i++) x[i] ^= ad[b + i]; aes_enc(w, x, x); }
	a[0] = 1;
	for (u32 p = 0, k = 1; p < l; p += 16, k++) { u32 z = l - p < 16 ? l - p : 16; a[14] = k >> 8; a[15] = k; aes_enc(w, a, s); for (u32 i = 0; i < z; i++) { u8 y = c[p + i], v = y ^ s[i]; o[p + i] = v; x[i] ^= open ? v : y; } aes_enc(w, x, x); }
	a[14] = a[15] = 0; aes_enc(w, a, s); for (int i = 0; i < 8; i++) t[i] = x[i] ^ s[i];
}
static const u8 *tk_of(const struct sta *s);
static void mgmt_on(int g, int b, int type, const u8 *to, const u8 *body, u32 n)
{
	static u8 f[512]; if (n > sizeof f - 24 - BIP_ROOM || (band[g].away && type != 0x40)) return;        /* on somebody else's channel only questions about networks go out */
	struct sta *s = b == UP ? up : find(to); if (s && s->bss != b) s = 0;
	int robust = type == 0xc0 || type == 0xa0 || type == 0xd0;     /* the only action frames we send are block ack and SA Query: both robust */
	memset(f, 0, 24); f[0] = type; memcpy(f + 4, to, 6); memcpy(f + 10, bss[b].mac, 6); memcpy(f + 16, b == UP ? to : bss[b].mac, 6); memcpy(f + 24, body, n);
	if (robust && to[0] & 1) { if (b != UP && bss[b].n.pmf) n = bip_add(&bss[b].igtk, f, 24 + n) - 24; }
	else if (robust && s && s->pmf && s->keyed) {
		u8 w[176], p[6], be[6]; put_pn(p, ++s->pn); for (int i = 0; i < 6; i++) be[i] = p[5 - i];
		f[1] |= 0x40; aes_key(tk_of(s), w); memmove(f + 32, f + 24, n); f[24] = p[0]; f[25] = p[1]; f[26] = 0; f[27] = 0x20; memcpy(f + 28, p + 2, 4); ccm(w, f, 24, be, 0, f + 32, n, f + 32, f + 32 + n); n += 16;
	}
	drv[g].tx(4, 127, f, 24 + n, drv[g].low, TX_BSS(num(b)) | (to[0] & 1 ? TX_NOACK : 0), 0);
}
static void mgmt(int b, int type, const u8 *to, const u8 *body, u32 n) { mgmt_on(band_of(b), b, type, to, body, n); }
static u32 airtime(u32 n, int kbps) { return n * 8000 / (kbps > 0 ? kbps : 6000) + 40; }      /* microseconds; 40 for what goes before and after a frame */
/* e: Ethernet frame. s = 0: to everybody in network b. 0 = sent, -1 = the radio has no room now */
static int data(int q, int b, struct sta *s, const u8 *e, u32 n, int more, int plain)
{
	static u8 own[1600]; u8 *f, pn[6]; int enc = !plain && *bss[b].n.psk, et = e[12] << 8 | e[13], a4 = b == UP && uplink.wds && et != 0x888e, h = a4 ? 30 : 24, tid = 0; const struct drv *d = DRV(b); u32 fl = TX_BSS(num(b)) | (s ? 0 : TX_NOACK);
	if (n < 14 || n > (a4 ? 1518 : 1514) || (et < 0x600 && (u32)et > n - 14)) return -2;    /* 4 more for a VLAN tag */
	int qos = s && s->wmm && !plain;
	if (qos) {
		static const u8 tq[8] = { 1, 0, 0, 1, 2, 2, 3, 3 };
		if (et == 0x800 && n > 15) tid = e[15] >> 5; else if (et == 0x86dd && n > 15) tid = e[14] >> 1 & 7; else if (et == 0x8100) tid = e[14] >> 5;
		if (q == 1) q = tq[tid];
	}
	if (!(f = d->room(q))) f = own;
	memset(f, 0, 32); f[0] = 8; f[1] = 2 | (more ? 0x20 : 0) | (enc ? 0x40 : 0);
	if (b == UP) { f[1] ^= a4 ? 1 : 3; memcpy(f + 4, s->mac, 6); memcpy(f + 10, bss[b].mac, 6); memcpy(f + 16, e, 6); if (a4) memcpy(f + 24, e + 6, 6); }
	else { memcpy(f + 4, e, 6); memcpy(f + 10, bss[b].mac, 6); memcpy(f + 16, e + 6, 6); }
	if (qos) {
		u16 sq = s->seq[tid]; s->seq[tid] = (sq + 1) & 4095; f[0] = 0x88; f[22] = sq << 4; f[23] = sq >> 4; f[h] = tid; h += 2;
		if (!tid && s->agg == 2) fl |= TX_AGG;
		u32 nw = now_ms(); if (!(s->cnt++ & 7) || nw - s->txat > 15) fl |= TX_REPORT;           /* light traffic: every packet counts, or a bad rate would stay for seconds */
		s->txat = nw;
	}
	if (et >= 0x600) { memcpy(f + h, et == 0x8137 || et == 0x80f3 ? "\xaa\xaa\3\0\0\xf8" : "\xaa\xaa\3\0\0\0", 6); memcpy(f + h + 6, e + 12, n - 12); n += h + 6 - 12; }
	else { memcpy(f + h, e + 14, et); n = h + et; }
	if (enc) put_pn(pn, s ? ++s->pn : ++bss[b].gpn);
	int r = d->tx(q, s ? WCID(s) : GRP(b), f, n, s ? plain ? d->low : 0 : d->all, fl, enc ? pn : 0);
	if (r && qos) s->seq[tid] = (s->seq[tid] - 1) & 4095;       /* not sent: no hole in the numbering */
	if (!r) {
		struct cnt *c = &tally[b]; c->txp++; c->txb += n; air_tx[band_of(b)] += airtime(n, s && !plain ? s->txrate : 0);
		if (s) { s->txp++; s->txb += n; } else if ((e[0] & e[1] & e[2] & e[3] & e[4] & e[5]) == 255) c->txbc++; else c->txm++;
	}
	return r;
}
static int asleep(int b) { for (int i = 0; i < NSTA; i++) if (sta[i].assoc && sta[i].bss == b && sta[i].ps) return 1; return 0; }
/* a radio that holds frames for sleepers takes only some: the rest stays here, in order. 1 = nothing left */
static int hand_on(struct sta *s) { struct pkt *p; while ((p = s->q) && data(1, s->bss, s, p->b, p->n, 0, 0) != -1) { pk_free(pop(&s->q)); s->qn--; } return !p; }
static void to_sta(struct sta *s, const u8 *e, u32 n)
{
	if (!away_of(s->bss) && (!s->ps || (DRV(s->bss)->holds && hand_on(s)))) { if (data(1, s->bss, s, e, n, 0, 0) != -1) return; if (!s->ps) { tally[s->bss].drops++; return; } }
	struct pkt *p; if (s->qn >= 32) { pk_free(pop(&s->q)); s->qn--; tally[s->bss].drops++; }
	if ((p = pk_new(e, n))) { push(&s->q, p); s->qn++; } else tally[s->bss].drops++;
}
int ap_send(const u8 *e, u32 n, const struct sta *from, int vid)
{
	if (!band[0].n && !band[1].n) return 0;
	if (w_want(e, n)) w_out(e, n, vid);
	if (!(e[0] & 1)) {
		struct sta *s = find(e); if (!s || !s->assoc || bss[s->bss].n.vid != vid) return 0;
		if (s->keyed && !(from && bss[from->bss].n.isolate)) to_sta(s, e, n);
		return 1;
	}
	EACH_BSS(b) {
		int any = 0; for (int i = 0; i < NSTA; i++) any |= sta[i].keyed && sta[i].bss == b && &sta[i] != from;
		if (!any || bss[b].n.vid != vid || (from && bss[b].n.isolate && (from->bss == b || !strcmp(bss[from->bss].n.ssid, bss[b].n.ssid)))) continue;       /* the same network on the other band is no way around */
		if (DRV(b)->holds) {    /* everybody gets a copy of their own. This firmware keeps broadcasts for sleepers itself, and forgets some whenever the beacons pause for a scan: they stay in the chip until none goes out any more */
			static u8 c[1600]; if (n > sizeof c) continue;
			memcpy(c, e, n); if (e[0] == 255) tally[b].txbc++; else tally[b].txm++;
			for (int i = 0; i < NSTA; i++) { struct sta *s = &sta[i]; if (s->keyed && s->bss == b && s != from) { memcpy(c, s->mac, 6); to_sta(s, c, n); } }
			continue;
		}
		if (!away_of(b) && !asleep(b)) { data(1, b, 0, e, n, 0, 0); continue; }
		struct pkt *p; if (bss[b].qn < 24 && (p = pk_new(e, n))) { push(&bss[b].q, p); bss[b].qn++; } else tally[b].drops++;       /* sleepers listen right after a beacon */
	}
	return 0;
}
static void sa_ask(struct sta *s);
static void flush(struct sta *s) { struct pkt *p; while ((p = pop(&s->q))) { data(1, s->bss, s, p->b, p->n, 0, 0); pk_free(p); } s->qn = 0; }
static void wake(struct sta *s) { s->ps = 0; if (s->sq) sa_ask(s); flush(s); }
/* the radio asks for these just before each beacon */
static u32 beacon(int b, const u8 **f)
{
	u8 *t = bss[b].beacon + bss[b].tim; memset(t + 4, 0, 5); t[4] = bss[b].qn > 0;
	for (int i = 0; i < NSTA; i++) if (sta[i].assoc && sta[i].bss == b && sta[i].ps && sta[i].qn) t[5 + (i + 1) / 8] |= 1 << (i + 1) % 8;
	*f = bss[b].beacon; return bss[b].bn;
}
static int afterbeacon(int b) { int k = 0; struct pkt *p; for (; k < 8 && (p = pop(&bss[b].q)); k++) { bss[b].qn--; if (data(8, b, 0, p->b, p->n, k < 7 && bss[b].qn > 0, 0)) k--; pk_free(p); } return k; }
u32 wifi2_beacon(int b, const u8 **f) { return beacon(b, f); } int wifi2_afterbeacon(int b) { return afterbeacon(b); }
u32 wifi5_beacon(int b, const u8 **f) { return beacon(NBSS + b, f); } int wifi5_afterbeacon(int b) { return afterbeacon(NBSS + b); }

/* ---- clients come and go ---- */
static void ba_end(struct sta *s, int tid);
static void drop(struct sta *s, int reason, const char *why)
{
	u8 r[2] = { reason, 0 }; struct pkt *p;
	if (reason) mgmt(s->bss, 0xc0, s->mac, r, 2);
	if (s->assoc) logf_("wifi: %02x:%02x:%02x:%02x:%02x:%02x left (%s)", s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5], why);
	w_left(s, reason && reason != 4 ? now_ms() : s->seen);         /* sent away: now; else it is gone since it was last heard */
	while ((p = pop(&s->q))) pk_free(p);
	ba_end(s, -1); DRV(s->bss)->client(WCID(s), 0, 0); memset(s, 0, sizeof *s);
}
/* a place in the table. When it is full, whoever began longest ago and never finished has to go: invented addresses must not lock others out */
static struct sta *slot(int b, const u8 *mac, int rssi)
{
	struct sta *s = 0;
	for (int i = 0; i < NSTA; i++) { struct sta *x = &sta[i]; if (!x->used) { s = x; break; } if (!x->keyed && (!s || (int32_t)(x->seen - s->seen) < 0)) s = x; }
	if (!s) return 0;
	if (s->used) drop(s, 0, "somebody else needs its place");
	s->used = 1; s->bss = b; memcpy(s->mac, mac, 6); s->seen = now_ms(); s->rssi = rssi; DRV(b)->client(WCID(s), s->mac, num(b)); return s;
}
static void sa_ask(struct sta *s);
/* for a client that authenticates. With protected management frames an existing connection stays until SA Query has shown that the client is
 * really gone, and moving to another of our networks has to wait for that too: 0 */
static struct sta *again(int b, const u8 *mac, int rssi)
{
	struct sta *s = find(mac); if (!s) return slot(b, mac, rssi);
	if (s->pmf && s->keyed && !s->gone) { if (s->bss == b) return s; if (!s->sq) sa_ask(s); return 0; }
	drop(s, 0, "joining again"); return slot(b, mac, rssi);
}
/* a broadcast with a client's address came from the home network: it has moved to another access point. A copy of its own frame that ran in
 * a circle comes at once, so only one that has been silent here counts. sure: what our clients send goes up under our own address, so it cannot
 * be such a copy; only something held back from before the client came here, which is over after a second */
void ap_moved(const u8 *mac, int sure) { struct sta *s = find(mac); if (s && s->keyed && !away_of(s->bss) && now_ms() - (sure ? s->since : s->seen) > 1000) { drop(s, 0, "seen at another access point"); mat_forget(mac, 1); } }
void ap_kick(const u8 *mac) { struct sta *s = find(mac); if (s) drop(s, 2, "asked by the controller"); }
/* Rate ladder, slowest first: value for the radio and kbit/s. A client starts by its signal; delivery reports move it. */
#define HT(m) (0x80 | (m))
#define OF(c) (0x40 | (c))
static const struct { u16 v, k; } lg[] = { { 0, 1000 }, { 1, 2000 }, { OF(11), 6000 }, { OF(10), 12000 }, { OF(14), 18000 }, { OF(9), 24000 }, { OF(13), 36000 }, { OF(8), 48000 }, { OF(12), 54000 } },
	h1[] = { { 0, 1000 }, { OF(11), 6000 }, { HT(0), 6500 }, { HT(1), 13000 }, { HT(2), 19500 }, { HT(3), 26000 }, { HT(4), 39000 }, { HT(5), 52000 }, { HT(6), 58500 }, { HT(7), 65000 } },
	h2[] = { { 0, 1000 }, { OF(11), 6000 }, { HT(0), 6500 }, { HT(1), 13000 }, { HT(2), 19500 }, { HT(3), 26000 }, { HT(4), 39000 }, { HT(11), 52000 }, { HT(12), 0 }, { HT(13), 0 }, { HT(14), 0 }, { HT(15), 0 } };
static const u32 h2k[] = { 78000, 104000, 117000, 130000 };
/* 5 GHz: one stream, then two if the client has them. The two lowest steps use 20 MHz, they reach furthest; one table entry has only one width */
static const u8 l5o[] = { 11, 15, 10, 14, 9, 13, 8, 12 }, l5a[] = { 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9 }, l5b[] = { 0, 1, 1, 2, 3, 4, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19 };
static u32 step5(const struct sta *s, int k)
{
	u32 m = s->ht ? s->two ? l5b[k] : l5a[k] : 0, w = k < 2 ? 0 : s->bw;
	return !s->ht ? W5_OFDM(l5o[k]) : s->vht ? W5_VHT((m >> 4) + 1, m & 15) | W5_BW(w) : W5_HT((m >> 4) * 8 + (m & 15)) | W5_BW(w);
}
static void ladder5(struct sta *s)
{
	int top = s->vht ? s->mcs > 8 && !s->bw ? 8 : s->mcs : 7, n = !s->ht ? 8 : (s->two ? 13 : 11) - (9 - top), lo; u16 r[4]; u32 v;
	if (s->rc >= n) s->rc = n - 1;
	if (s->rc < 0) s->rc = 0;
	lo = s->ht && s->rc > 1 ? 2 : 0;
	for (int i = 0; i < 4; i++) { int k = i == 3 ? lo : s->rc - (i == 2 ? 3 : i); r[i] = step5(s, k < lo ? lo : k); }
	v = step5(s, s->rc); s->txrate = wifi5_kbps(v | (s->ht && s->sgi && !(v & W5_SGI) ? W5_SGI : 0)); s->good = s->bad = 0; wifi5_rates(WCID(s), r);
}
static void ladder(struct sta *s)
{
	if (band_of(s->bss)) { ladder5(s); return; }
	int n = !s->ht ? 9 : s->two ? 12 : 10; u16 r[4];
	if (s->rc >= n) s->rc = n - 1;
	if (s->rc < 0) s->rc = 0;
	for (int i = 0; i < 4; i++) { int k = s->rc - i - (i == 3 ? s->rc / 3 : 0); if (k < 0) k = 0; r[i] = (!s->ht ? lg : s->two ? h2 : h1)[k].v; }
	s->txrate = s->ht && s->two && s->rc > 7 ? (int)h2k[s->rc - 8] : (!s->ht ? lg : s->two ? h2 : h1)[s->rc].k; if (s->sgi) s->txrate = s->txrate / 9 * 10;
	s->good = s->bad = 0; drv[0].rates(WCID(s), r);
}
static void speed(struct sta *s) { if (s->cls) return; s->cls = 1; if (band_of(s->bss)) s->rc = s->rssi > -52 ? 9 : s->rssi > -60 ? 7 : s->rssi > -68 ? 5 : s->rssi > -76 ? 3 : 1; else s->rc = s->rssi > -55 ? 9 : s->rssi > -65 ? 7 : s->rssi > -75 ? 5 : s->rssi > -82 ? 3 : 1; s->rcat = now_ms(); s->hold = 1000; ladder(s); }
static void sent(int g, int w, int step, int tries, int ok)
{
	struct sta *s = &sta[w - 1]; if (w < 1 || w > NSTA + 1 || !s->assoc || !s->cls || band_of(s->bss) != g) return;
	u32 k = s->txp - s->rep, again; s->rep = s->txp; k = k < 1 ? 1 : k > 8 ? 8 : k;           /* only some frames are reported back: each speaks for those before it */
	again = tries > 1 ? (tries - 1) * k : 0; s->retries += again; tally[s->bss].retries += again; if (!ok) { s->fail += k; tally[s->bss].fail += k; }
	if (ok && !step) s->good++; else s->bad++;
	int n = s->good + s->bad; u32 t = now_ms();
	if (n < 8) return;
	if (s->bad * 2 > n) { s->hold = t - s->rcat < 1500 && s->hold < 16000 ? s->hold * 2 : s->hold; s->rc--; s->rcat = t; ladder(s); }        /* a step up that failed at once is not tried again soon */
	else if (s->bad * 5 < n && t - s->rcat > (u32)s->hold) { if (t - s->rcat > 20000) s->hold = 1000; s->rc++; s->rcat = t; ladder(s); }
	else if (n >= 64) { s->good /= 2; s->bad /= 2; }
}
void wifi2_sent(int w, int step, int tries, int ok, u32 rate) { (void)rate; sent(0, w, step, tries, ok); }
void wifi5_sent(int w, int step, int tries, int ok, u32 rate) { (void)rate; sent(1, w, step, tries, ok); }
static void open_port(struct sta *s) { static int once; if (!once) { once = 1; stage(ST_CLIENT); } s->keyed = 1; s->since = now_ms(); w_open(s); mat_forget(s->mac, 0); logf_("wifi: %02x:%02x:%02x:%02x:%02x:%02x joined%s, %d dBm", s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5], band_of(s->bss) ? " on 5 GHz" : "", s->rssi); net_arrived(s); }

/* ---- four-way handshake and group key ---- */
static int kver(int akm) { return akm == 2 ? 2 : akm == 6 ? 3 : 0; }            /* key descriptor version: 0 = the AKM says it */
static void kmic(int akm, const u8 *kck, const u8 *p, u32 n, u8 *m) { if (akm == 2) hmac_sha1(kck, 16, p, n, m); else aes_cmac(kck, &(struct seg){ p, n }, 1, m); }
static void eapol(struct sta *s, int info, const u8 *kd, int kn)
{
	static u8 e[14 + 99 + 160]; struct bss *b = &bss[s->bss]; u8 *k = e + 18, m[20]; int n = 95 + kn, pair = info & 8;
	memset(e, 0, sizeof e); memcpy(e, s->mac, 6); memcpy(e + 6, b->mac, 6); e[12] = 0x88; e[13] = 0x8e; info |= kver(s->akm);
	e[14] = 2; e[15] = 3; e[16] = n >> 8; e[17] = n;
	k[0] = 2; k[1] = info >> 8; k[2] = info; if (pair) k[4] = 16; s->replay++; for (int i = 0; i < 8; i++) k[5 + i] = s->replay >> (56 - 8 * i);
	if (pair) memcpy(k + 13, s->anonce, 32);
	if (info & 0x1000 && pair) put_pn(k + 61, b->gpn);             /* older broadcasts are repeats. A new key starts at 0 */
	k[93] = kn >> 8; k[94] = kn; if (kn) memcpy(k + 95, kd, kn);
	if (info & 0x100) { kmic(s->akm, s->ptk, e + 14, 4 + n, m); memcpy(k + 77, m, 16); }
	if (pair) data(3, s->bss, s, e, 18 + n, 0, 1); else to_sta(s, e, 18 + n);
	s->at = now_ms();
}
static void hs_send(struct sta *s)
{
	struct bss *b = &bss[s->bss]; static u8 d[128], w[136]; int n = 0;
	if (s->hs == 1) { if (s->pm) { memcpy(d, "\xdd\x14\0\x0f\xac\4", 6); memcpy(d + 6, s->pm->id, 16); n = 22; } eapol(s, 0x0088, d, n); }
	if (s->hs == 3 || s->hs == 5) {         /* 5: only the new group key */
		int m = s->hs == 5; if (!m) n = our_rsn(s->bss, d);
		memcpy(d + n, "\xdd\x16\x00\x0f\xac\x01\x01\x00", 8); d[n + 6] = m ? b->kid ^ 3 : b->kid; memcpy(d + n + 8, m ? b->ngtk : b->gtk, 16); n += 24;
		if (s->pmf) { bip_kde(m ? &b->nigtk : &b->igtk, d + n); n += BIP_KDE; }
		if (n & 7) { d[n++] = 0xdd; while (n & 7) d[n++] = 0; }
		wrap(s->ptk + 16, d, n / 8, w); eapol(s, m ? 0x1380 : 0x13c8, w, n + 8);
	}
}
/* A new group key: everybody gets it, then we begin to use it. Clients that joined meanwhile with the old one get it right after. */
static void gk_begin(int n)
{
	struct bss *b = &bss[n]; rnd(b->ngtk, 16); rnd(b->nigtk.key, 16); b->nigtk.id = b->igtk.id ^ 1; b->nigtk.ipn = 0; b->rolling = 1;
	for (struct sta *s = sta; s < sta + NSTA; s++) if (s->keyed && s->bss == n) { s->hs = 5; s->tries = 0; hs_send(s); }
}
static void gk_tick(int n)
{
	struct bss *b = &bss[n]; u32 t = now_ms(); if (!*b->n.psk) return;
	if (!b->rolling) { if (b->n.rekey && t - b->gkat > b->n.rekey * 1000u) gk_begin(n); return; }
	for (int i = 0; i < NSTA; i++) if (sta[i].keyed && sta[i].bss == n && sta[i].hs == 5) return;
	memcpy(b->gtk, b->ngtk, 16); b->igtk = b->nigtk; b->kid ^= 3; b->gpn = 0; b->rolling = 0; b->gkat = t; DRV(n)->key(GRP(n), b->kid, b->gtk);
}
static int same(const u8 *a, const u8 *b, int n) { u8 x = 0; while (n--) x |= *a++ ^ *b++; return !x; }
static void ptk_of(int akm, const u8 *pmk, const u8 *a, const u8 *s, const u8 *an, const u8 *sn, u8 t[48])
{
	if (akm != 2) { wpa3_ptk(pmk, a, s, an, sn, t); return; }
	u8 x[100], h[20]; int w = memcmp(a, s, 6) < 0, v = memcmp(an, sn, 32) < 0; memcpy(x, "Pairwise key expansion", 23);
	memcpy(x + 23, w ? a : s, 6); memcpy(x + 29, w ? s : a, 6); memcpy(x + 35, v ? an : sn, 32); memcpy(x + 67, v ? sn : an, 32);
	for (int i = 0; i < 3; i++) { x[99] = i; hmac_sha1(pmk, 32, x, 100, h); memcpy(t + 20 * i, h, i < 2 ? 20 : 8); }
}
static const u8 *ie(const u8 *p, const u8 *e, int id) { for (; e - p >= 2 && e - p - 2 >= p[1]; p += 2 + p[1]) if (*p == id) return p; return 0; }
static void keep_rsnx(u8 *o, const u8 *q) { memset(o, 0, 8); if (q) memcpy(o, q, q[1] > 6 ? 8 : q[1] + 2); }             /* o: 8 bytes, all zero = it had none */
static int same_rsnx(const u8 *o, const u8 *q) { u8 x[8]; keep_rsnx(x, q); return !memcmp(o, x, 8); }
static void eapol_in(struct sta *s, const u8 *p, u32 n)         /* from the 802.1X version byte on */
{
	static u8 c[400]; const u8 *k = p + 4; u8 m[20]; u64 rp = 0;
	if (n < 99 || p[1] != 3 || !*bss[s->bss].n.psk || !s->akm) return;
	u32 l = 4 + (p[2] << 8 | p[3]), info = k[1] << 8 | k[2], kn = k[93] << 8 | k[94];
	if (l > n || l < 99 || l > sizeof c || kn > l - 99 || k[0] != 2 || (info & 0x188) != (s->hs == 5 ? 0x100 : 0x108)) return;       /* with MIC, not from an access point; the group key's answer is not pairwise */
	for (int i = 0; i < 8; i++) rp = rp << 8 | k[5 + i];
	if (rp != s->replay || (int)(info & 7) != kver(s->akm)) return;
	u8 t[48]; const u8 *key = s->ptk;
	if (s->hs == 1 && !(info & 0x200)) {
		ptk_of(s->akm, s->pm ? s->pm->pmk : bss[s->bss].pmk, bss[s->bss].mac, s->mac, s->anonce, k + 13, t);
		key = t;
	} else if (s->hs != 3 && s->hs != 5) return;
	memcpy(c, p, l); memset(c + 4 + 77, 0, 16); kmic(s->akm, key, c, l, m);
	if (!same(m, k + 77, 16)) { if (s->hs == 1 && !s->pm) w_bad(s->mac, s->bss, 0), logf_("wifi: %02x:%02x:%02x:%02x:%02x:%02x used a wrong password", s->mac[0], s->mac[1], s->mac[2], s->mac[3], s->mac[4], s->mac[5]); return; }
	if (s->hs == 1) {
		const u8 *d = k + 95;
		if (kn < 2 || kn < 2u + d[1] || d[0] != 48 || d[1] + 2 > 64 || memcmp(d, s->rsn, d[1] + 2) || (s->akm == 8 && !same_rsnx(s->rsnx, ie(d, d + kn, 244)))) { drop(s, 17, "join details changed on the way"); return; }
		memcpy(s->ptk, t, 48); s->hs = 3; s->tries = 0; hs_send(s);
	} else if (s->hs == 5) { s->hs = 4; s->tries = 0; }
	else if (info & 0x200) {
		s->hs = 4; s->pn = 0; memset(s->rpn, 0, sizeof s->rpn); DRV(s->bss)->key(WCID(s), 0, s->ptk + 32); open_port(s);
		if (bss[s->bss].rolling) { s->hs = 5; s->tries = 0; hs_send(s); }
	}
}

/* ---- management frame protection ---- */
/* A management frame from s that could throw it out or change how we talk. 0 = not to be believed; else it is left without security header.
 * The radio may have decrypted it already or not. */
static int believed(struct sta *s, const u8 **fp, u32 *np, const struct rxinfo *r)
{
	static u8 o[512]; const u8 *f = *fp; u32 n = *np; u64 pn = 0; int on = s->pmf && s->keyed;
	if (!(f[1] & 0x40)) return !on;
	if (!on) return 0;
	if (r->decrypted) pn = (u64)r->pn_hi << 32 | r->pn_lo;
	else {
		if (n < 24 + 16 || n > sizeof o || (f[27] & 0xe0) != 0x20) return 0;
		const u8 be[6] = { f[31], f[30], f[29], f[28], f[25], f[24] }; for (int i = 0; i < 6; i++) pn = pn << 8 | be[i];
		u8 w[176], t[8]; n -= 16; memcpy(o, f, 24); aes_key(tk_of(s), w); ccm(w, f, 24, be, 1, f + 32, n - 24, o + 24, t); if (!same(t, f + n + 8, 8)) return 0;
		*fp = o; *np = n;
	}
	if (pn <= s->rpn[17]) return 0;
	s->rpn[17] = pn; return 1;
}
/* SA Query: is the other side still the one we share keys with? Asked when somebody without them claims to be it */
static void sa_ask(struct sta *s)
{
	u8 o[4] = { 8, 0 }; if (!s->sq) rnd(s->sqid, 2);
	if (s->sq < 255) s->sq++;
	s->sqat = now_ms();
	if (s->ps && DRV(s->bss)->holds) {      /* asleep: an empty frame, held until it wakes; then we ask again */
		u8 f[24] = { 0x48, 2 }; memcpy(f + 4, s->mac, 6); memcpy(f + 10, bss[s->bss].mac, 6); memcpy(f + 16, bss[s->bss].mac, 6); DRV(s->bss)->tx(1, WCID(s), f, 24, 0, TX_BSS(num(s->bss)), 0);
	} else if (s->ps) { struct pkt *p; if (!s->qn && (p = pk_new(o, 0))) { push(&s->q, p); s->qn++; } return; }              /* asleep: the empty packet makes the beacon call it */
	memcpy(o + 2, s->sqid, 2); mgmt(s->bss, 0xd0, s->mac, o, 4);
}
static int sa_silent(struct sta *s)     /* 1 = no answer, that was the last try */
{
	if (!s->sq || away_of(s->bss) || now_ms() - s->sqat < 200) return 0;
	if (s->sq < (s->ps ? 20 : 5)) { sa_ask(s); return 0; }
	s->sq = 0; return 1;
}

/* ---- WPA3: SAE, results kept for coming back ---- */
static struct pmksa *pmk_find(const u8 *mac, int b) { for (u32 i = 0; i < sizeof pmks / sizeof *pmks; i++) if (pmks[i].at && pmks[i].b == b && !memcmp(pmks[i].mac, mac, 6)) return &pmks[i]; return 0; }
static void pmk_keep(int b, const struct sae *x)
{
	struct pmksa *p = pmk_find(x->peer, b); u32 t = now_ms();
	if (!p) for (u32 i = 0; i < sizeof pmks / sizeof *pmks; i++) {
		struct pmksa *q = &pmks[i]; int busy = 0; if (!q->at) { p = q; break; }
		for (int k = 0; k < NSTA; k++) busy |= sta[k].pm == q && sta[k].assoc;
		if (!busy && (!p || t - q->at > t - p->at)) p = q;
	}
	if (!p) return;
	memcpy(p->mac, x->peer, 6); p->b = b; p->at = stamp(); memcpy(p->pmk, x->pmk, 32); memcpy(p->id, x->pmkid, 16);
}
void sae_tx(const u8 own[6], const u8 peer[6], const u8 *b, u32 n)
{
	if (uplink.st && !memcmp(own, bss[UP].mac, 6)) { mgmt(UP, 0xb0, peer, b, n); return; }
	EACH_BSS(i) if (!memcmp(own, bss[i].mac, 6)) mgmt(i, 0xb0, peer, b, n);
}
static void up_sae(struct sae *x, int why);
void sae_result(struct sae *x, int why)
{
	int b = x->net - snet; const u8 *m = x->peer; struct sta *s; if (x->client) { up_sae(x, why); return; }
	if (why == SAE_WRONG) w_bad(m, b, 0), logf_("wifi: %02x:%02x:%02x:%02x:%02x:%02x used a wrong password", m[0], m[1], m[2], m[3], m[4], m[5]);
	if (why != SAE_OK) return;
	pmk_keep(b, x); if ((s = again(b, m, -60))) { s->sae = 1 + x->h2e; w_auth(m, b, 0); }
}
int ap_work(void) { return sae_work(); }

/* ---- frames from the air ---- */
static u32 rates(int g, u8 *o) { memcpy(o, g ? "\1\10\x8c\x12\x98\x24\xb0\x48\x60\x6c" : "\1\10\x82\x84\x8b\x96\x0c\x12\x18\x24\x32\4\x30\x48\x60\x6c", g ? 10 : 16); return g ? 10 : 16; }
static u32 abilities(int g, u8 *o, int op)              /* 802.11n and ac; op: also how the network works now */
{
	u8 v[12]; int c = band[g].chan, f = c - (c < 149 ? 36 : 149); u32 n = 28, l = drv[g].caps(o + 2, v); o[0] = 45; o[1] = 26;
	if (op) { memset(o + n, 0, 24); o[n] = 61; o[n + 1] = 22; o[n + 2] = c; if (band[g].width > 20) o[n + 3] = (f & 4 ? 3 : 1) | 4; n += 24; }     /* where the second 20 MHz are */
	if (l) { o[n] = 191; o[n + 1] = l; memcpy(o + n + 2, v, l); n += 2 + l; if (op) { memcpy(o + n, "\xc0\5\1\0\0\xfc\xff", 7); o[n + 3] = c - (f & 15) + 6; n += 7; } }
	return n;
}
static u32 more_ies(int g, u8 *o)               /* that and priorities */
{
	static const u8 w[] = { 221, 24, 0, 0x50, 0xf2, 2, 1, 1, 0, 0, 3, 0xa4, 0, 0, 0x27, 0xa4, 0, 0, 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0 };
	u32 n = abilities(g, o, 1); memcpy(o + n, w, sizeof w); return n + sizeof w;
}
static u32 describe(int b, u8 *o, int beacon)           /* body of a beacon or probe answer */
{
	int g = band_of(b); u32 n = 12, sl = strlen(bss[b].n.ssid); memset(o, 0, 12); o[8] = 100; o[10] = 0x01 | (*bss[b].n.psk ? 0x10 : 0); o[11] = g ? 0 : 4;
	o[n++] = 0; if (beacon && bss[b].n.hide) o[n++] = 0; else { o[n++] = sl; memcpy(o + n, bss[b].n.ssid, sl); n += sl; }
	u8 xr[6]; n += rates(g, o + n); if (!g) { n -= 6; memcpy(xr, o + n, 6); o[n++] = 3; o[n++] = 1; o[n++] = band[g].chan; }
	if (beacon) { bss[b].tim = 24 + n; memcpy(o + n, "\5\7\0\1\0\0\0\0\0", 9); n += 9; }
	if (!g) { memcpy(o + n, "\x2a\1\0", 3); n += 3; memcpy(o + n, xr, 6); n += 6; }
	if (*bss[b].n.psk) n += our_rsn(b, o + n);
	return n + more_ies(g, o + n);
}
static void learn(struct sta *s, const u8 *p, const u8 *e)              /* what the other side can do, from its elements; s->wmm is known already */
{
	int g = band_of(s->bss), w = band[g].width; const u8 *h = ie(p, e, 45), *v = ie(p, e, 191); if (!s->wmm) return;
	if (h && h[1] < 26) h = 0;
	if (!h || !g || w < 80 || (v && v[1] < 12)) v = 0;
	if (h) { s->ht = 1; s->two = h[6] != 0; s->bw = g && w > 20 && h[2] & 2; s->sgi = h[2] >> (s->bw ? 6 : 5) & 1; s->mcs = 7; }
	if (v) { int m = v[6] | v[7] << 8; s->vht = 1; s->bw = 2; s->sgi = v[2] >> 5 & 1; s->two = (m >> 2 & 3) != 3; s->mcs = (m & 3) == 3 ? 7 : 7 + (m & 3); }
	s->most = s->bw | s->two << 4; if (h || g) drv[g].ht(WCID(s), h ? h + 2 : 0, v ? v + 2 : 0);
}
static int join_rsn(struct sta *s, const u8 *r, const u8 *x)            /* a client's choice: status code, 0 = good. x: its RSNXE */
{
	static const u8 ccmp[] = { 0, 0x0f, 0xac, 4 }; const struct apnet *a = &bss[s->bss].n; const u8 *p; int l, n, akm, caps, ids = 0; struct pmksa *k;
	if (!r || (l = r[1]) < 18 || l > 62) return 43;
	p = r + 2; if (p[0] != 1 || p[1] || memcmp(p + 2, ccmp, 4) || p[6] != 1 || p[7] || memcmp(p + 8, ccmp, 4) || p[12] != 1 || p[13] || memcmp(p + 14, ccmp, 3)) return 43;
	akm = p[17]; if (!(akm == 2 && a->sae != 2) && !(akm == 8 && a->sae)) return 43;
	caps = l >= 20 ? p[18] : 0; if (l >= 22) { ids = p[20] | p[21] << 8; if (ids > (l - 22) / 16) return 40; } n = 22 + 16 * ids;
	if (caps & PMF_MUST && !(caps & PMF_CAN && a->pmf)) return 31;
	if (!(caps & PMF_CAN) && (a->pmf == 2 || akm == 8)) return 31;
	int pmf = a->pmf && caps & PMF_CAN; if (pmf && l >= n + 4 && memcmp(p + n, "\0\x0f\xac\6", 4)) return 46;
	if (akm == 8) {
		k = pmk_find(s->mac, s->bss); if (!k) return 53;
		if (!s->sae) { int hit = 0; for (int i = 0; i < ids; i++) hit |= same_ct(p + 22 + 16 * i, k->id, 16); if (!hit) return 53; }
		else if (s->sae == 1 && x && x[1] && x[2] & 0x20) return 1;     /* knows hash to element but did not see that we do: somebody changed our beacon */
		s->pm = k;
	}
	s->akm = akm; s->pmf = pmf; return 0;
}
static void up_eapol(const u8 *p, u32 n); static int up_group(const u8 **f, u32 *n);
static void to_wire(struct sta *s, const u8 *da, const u8 *sa, const u8 *p, u32 n)       /* p: LLC header and payload. The 6 bytes before it and the header itself may be overwritten */
{
	static u8 own[1520]; u8 *e = own, ad[12]; u32 l = 12;
	if ((s == up ? !memcmp(sa, bss[UP].mac, 6) : memcmp(sa, s->mac, 6)) || n < 8 || n > (s == up ? 1512 : 1508)) return;      /* clients only under their own address; our own broadcasts come back from above */
	memcpy(ad, da, 6); memcpy(ad + 6, sa, 6);
	int snap = !memcmp(p, "\xaa\xaa\3\0\0\0", 6) || !memcmp(p, "\xaa\xaa\3\0\0\xf8", 6);
	if (snap && p[6] == 0x88 && p[7] == 0x8e) { if (!memcmp(ad, bss[s->bss].mac, 6)) { if (s == up) up_eapol(p + 8, n - 8); else eapol_in(s, p + 8, n - 8); } return; }
	if (!s->keyed) return;
	if (snap && n >= 54 && accel & AC_DECAP) { e = (u8 *)p - 6; l += n - 6; }       /* the addresses go where the LLC header was; no filling up needed at this size */
	else if (snap) { memcpy(e + 12, p + 6, n - 6); l += n - 6; } else { e[12] = n >> 8; e[13] = n; memcpy(e + 14, p, n); l = 14 + n; }
	memcpy(e, ad, 12); s->rxp++; s->rxb += l;
	if (s != up && (s->rxp <= 64 || w_want(e, l))) w_in(s, e, l);
	{ struct cnt *c = &tally[s->bss]; c->rxp++; c->rxb += l; air_rx[band_of(s->bss)] += airtime(l, s->rxrate); if (ad[0] & 1) { if (ad[0] == 255) c->rxbc++; else c->rxm++; } }
	if (s == up) { while (l < 60) e[l++] = 0; from_up(e, l); return; }
	if (ap_send(e, l, s, bss[s->bss].n.vid)) return;
	while (l < 60) e[l++] = 0;
	air_to_wire(e, l, s);
}
static u32 hlen(const u8 *f) { return 24 + ((f[1] & 3) == 3 ? 6 : 0) + (f[0] & 0x80 ? 2 : 0); }        /* of a data frame */
static void data_in2(struct sta *s, const u8 *f, u32 n, const struct rxinfo *r)
{
	int qos = f[0] & 0x80, enc = *bss[s->bss].n.psk, a4 = (f[1] & 3) == 3; u32 h = hlen(f); if (n < h + 8) return; int tid = qos ? f[h - 2] & 15 : 16;
	struct cnt *c = &tally[s->bss]; if ((f[1] & 4) || (f[22] & 15) || (f[0] & 0x40)) { c->rxdrop += !(f[0] & 0x40); return; }           /* pieces of frames and empty ones are not taken */
	if (s == up && f[4] & 1 && enc) { if (!s->keyed || !up_group(&f, &n)) return; }        /* encrypted with the group key */
	else if (r->decrypted) {
		u64 pn = (u64)r->pn_hi << 32 | r->pn_lo; if (!s->keyed || !enc) return;
		if (pn <= s->rpn[tid]) { c->rxdrop++; return; }
		s->rpn[tid] = pn; s->gone = 0;
	} else if (f[1] & 0x40) { c->rxbad++; return; }
	else if (enc && s->keyed) { c->rxdrop++; return; }
	const u8 *p = f + h; n -= h;
	if (!(qos && f[h - 2] & 0x80)) { if (s == up) to_wire(s, a4 ? f + 16 : f + 4, a4 ? f + 24 : f + 16, p, n); else to_wire(s, f + 16, f + 10, p, n); return; }
	if (!memcmp(p, "\xaa\xaa\3\0\0\0", 6)) { c->rxdrop++; return; }          /* forged aggregate */
	while (n >= 14 + 8) { u32 l = p[12] << 8 | p[13], a = (14 + l + 3) & ~3u; if (l > n - 14) return; to_wire(s, p, p + 6, p + 14, l); if (!s->used || a >= n) return; p += a; n -= a; }
}
/* ---- block acknowledgement: frames of an aggregate can arrive out of order ---- */
#define WIN 64
static struct ba { struct sta *s; int tid, head, held, begun; struct pkt *slot[WIN]; } ba[16];
static struct ba *ba_find(struct sta *s, int tid) { for (int i = 0; i < 16; i++) if (ba[i].s == s && ba[i].tid == tid) return &ba[i]; return 0; }
static void ba_pass(struct ba *x, struct pkt *p) { struct sta *s = x->s; x->held--; if (s->assoc) data_in2(s, p->b, p->n, &p->r); pk_free(p); }
static void ba_run(struct ba *x) { while (x->s && x->slot[x->head % WIN]) { struct pkt *p = x->slot[x->head % WIN]; x->slot[x->head % WIN] = 0; x->head = (x->head + 1) & 4095; ba_pass(x, p); } }
static void ba_to(struct ba *x, int head)               /* give up on what is missing before head */
{
	for (int i = 0; i < WIN && x->s && x->head != head; i++) { struct pkt *p = x->slot[x->head % WIN]; x->slot[x->head % WIN] = 0; x->head = (x->head + 1) & 4095; if (p) ba_pass(x, p); }
	x->head = head; ba_run(x);
}
static void ba_end(struct sta *s, int tid)
{
	for (int i = 0; i < 16; i++) if (ba[i].s == s && (tid < 0 || ba[i].tid == tid)) { for (int k = 0; k < WIN; k++) if (ba[i].slot[k]) pk_free(ba[i].slot[k]); memset(&ba[i], 0, sizeof ba[i]); }
}
static void data_in(struct sta *s, const u8 *f, u32 n, const struct rxinfo *r)
{
	int sn = (f[22] | f[23] << 8) >> 4; struct ba *x = (f[0] & 0xc0) == 0x80 && n >= hlen(f) ? ba_find(s, f[hlen(f) - 2] & 15) : 0; struct pkt *p;
	if (!x) { data_in2(s, f, n, r); return; }
	if (((sn - x->head) & 4095) >= 2048) { if (!x->begun) data_in2(s, f, n, r); return; }          /* old or a repeat */
	x->begun = 1;
	if (sn == x->head) { x->head = (sn + 1) & 4095; data_in2(s, f, n, r); if (x->s) ba_run(x); return; }
	if (((sn - x->head) & 4095) >= WIN) { ba_to(x, (sn - WIN + 1) & 4095); if (!x->s) return; }
	if (sn == x->head) { data_in(s, f, n, r); return; }
	if (x->slot[sn % WIN] || !(p = pk_new(f, n))) return;
	p->r = *r; p->at = now_ms(); x->slot[sn % WIN] = p; x->held++;
}
static void ba_tick(void)
{
	for (int i = 0; i < 16; i++) if (ba[i].s && ba[i].held) for (int k = 1; k < WIN; k++) {
		struct pkt *p = ba[i].slot[(ba[i].head + k) % WIN]; if (!p) continue;
		if (now_ms() - p->at > 60) ba_to(&ba[i], (ba[i].head + k) & 4095);
		break;
	}
}
static void action(struct sta *s, const u8 *p, u32 n)
{
	u8 o[9] = { 3 };
	if (n >= 4 && p[0] == 8 && s->pmf) {    /* SA Query */
		if (!p[1]) { o[0] = 8; o[1] = 1; o[2] = p[2]; o[3] = p[3]; mgmt(s->bss, 0xd0, s->mac, o, 4); } else if (p[1] == 1 && s->sq && !memcmp(p + 2, s->sqid, 2)) s->sq = 0;
		return;
	}
	if (n >= 3 && p[0] == 21 && p[1] == 2 && s->vht && !(p[2] & 0x80)) {    /* it wants less for now, to save power, or all of it again */
		int w = p[2] & 3, m = s->most & 3; s->bw = w < m ? w : m; s->two = s->most >> 4 && p[2] >> 4 & 7; if (s->cls) ladder(s);
		return;
	}
	if (n < 6 || p[0] != 3) return;
	if (p[1] == 0 && n >= 9) {              /* the client wants to send aggregates */
		int par = p[3] | p[4] << 8, tid = par >> 2 & 15, i = 0, ok = tid < 8 && (par & 2); ba_end(s, tid);
		while (i < 16 && ba[i].s) i++;
		if (i == 16) ok = 0;
		int sz = par >> 6 & 1023; if (!sz || sz > WIN) sz = WIN;
		if (ok) { ba[i].s = s; ba[i].tid = tid; ba[i].head = (p[7] | p[8] << 8) >> 4; DRV(s->bss)->ba_rx(WCID(s), s->mac, tid, ba[i].head, sz); }
		o[1] = 1; o[2] = p[2]; o[3] = ok ? 0 : 37; par = 2 | tid << 2 | sz << 6; o[5] = par; o[6] = par >> 8; o[7] = p[5]; o[8] = p[6]; mgmt(s->bss, 0xd0, s->mac, o, 9);
	} else if (p[1] == 1 && n >= 9 && s->agg == 1 && p[2] == s->token) {
		int par = p[5] | p[6] << 8, sz = par >> 6 & 1023; if (p[3] || p[4] || (par >> 2 & 15)) { s->agg = 0; s->aggat = now_ms() + 30000; return; }
		DRV(s->bss)->ba_tx(WCID(s), 0, s->seq[0], sz && sz < 64 ? sz : 64); s->agg = 2;
	} else if (p[1] == 2) {
		int par = p[2] | p[3] << 8; if (par >> 11 & 1) { ba_end(s, par >> 12); DRV(s->bss)->ba_rx(WCID(s), s->mac, par >> 12, 0, 0); } else if (!(par >> 12) && s->agg) { DRV(s->bss)->ba_tx(WCID(s), 0, 0, 0); s->agg = 0; s->aggat = now_ms() + 10000; }
	}
}
static void ask_agg(struct sta *s)
{
	u32 t = now_ms(); u8 o[9] = { 3, 0, ++s->token, 2 | (64 << 6 & 255), 64 >> 2, 0, 0, s->seq[0] << 4, s->seq[0] >> 4 };
	s->agg = 1; s->aggat = t; mgmt(s->bss, 0xd0, s->mac, o, 9);
}
static int rate_of(int g, const struct rxinfo *r)
{
	static const int k[4] = { 1000, 2000, 5500, 11000 }, o[8] = { 48000, 24000, 12000, 6000, 54000, 36000, 18000, 9000 }, h[8] = { 6500, 13000, 19500, 26000, 39000, 52000, 58500, 65000 };
	return g ? (int)wifi5_kbps(wifi5_rxrate(r)) : r->ht ? r->rate < 16 ? h[r->rate & 7] << (r->rate >> 3) : 0 : r->rate & 8 ? o[r->rate & 7] : k[r->rate & 3];
}
/* ---- we as a station of another access point ---- */
static struct { u8 anonce[32], snonce[32], tk[48], gw[4][176], ghave, m2, put; u64 gpn[4], replay; int any, tkip; u8 rsn[52], rsnx[8]; struct bip igtk[2]; int reuse; } sp;       /* tkip: gw holds the plain key, gpn the next number; rsn: our security element, with the group cipher of the network above; rsnx: its RSNXE; reuse: joining with a kept key */
static u32 upat; static int uptries;
static struct { u8 mac[6], pmk[32], id[16]; u32 at; } upm;      /* the last SAE result with an access point above */
static u8 nosae[6];                     /* this one offers WPA3 but it did not work: WPA2 */
static struct { int ch; u32 at, done; } csa;                    /* the access point above is about to change its channel */
static const u8 *tk_of(const struct sta *s) { return s == up ? sp.tk + 32 : s->ptk + 32; }
static u8 *upmk(void) { return up->akm == 8 ? upm.pmk : bss[UP].pmk; }
void up_leave(const char *why)
{
	struct pkt *p; if (!uplink.st) return;
	if (uplink.st >= UP_ASSOC) { u8 r[2] = { 3, 0 }; mgmt(UP, 0xc0, up->mac, r, 2); }
	logf_("wifi: uplink to \"%s\" %s: %s", bss[UP].n.ssid, uplink.st == UP_ON ? "lost" : "failed", why);
	if (uplink.st != UP_ON) { if (up->akm == 8) memset(&upm, 0, sizeof upm); else memset(nosae, 0, 6); }            /* neither way is held on to when it fails */
	uplink.st = UP_OFF; uplink.why = why; while ((p = pop(&up->q))) pk_free(p);
	ba_end(up, -1); DRV(UP)->client(WCID(up), 0, 0); memset(up, 0, sizeof *up); csa.ch = 0;
	for (int i = 0; i < NSAE; i++) if (saes[i].st && saes[i].client) sae_end(&saes[i]);
}
static u32 up_rsn(u8 *o) { u32 n = sp.rsn[1] + 2; memcpy(o, sp.rsn, n); if (up->akm == 8) { memcpy(o + n, rsnx, sizeof rsnx); n += sizeof rsnx; } return n; }
static void up_ask(void)                /* authentication or association request */
{
	static u8 o[340]; struct apnet *a = &bss[UP].n; int g = uplink.g; u32 n; upat = now_ms(); uptries++;
	if (uplink.st == UP_AUTH && up->akm == 8 && !sp.reuse) { if (sae_start(&snet[UP], bss[UP].mac, up->mac, sp.rsnx[1] && sp.rsnx[2] & 0x20)) up_leave("WPA3 could not begin"); return; }      /* repeats by itself */
	if (uplink.st == UP_AUTH) { memcpy(o, "\0\0\1\0\0\0", 6); mgmt(UP, 0xb0, up->mac, o, 6); return; }
	o[0] = 0x01 | (*a->psk ? 0x10 : 0); o[1] = g ? 0 : 4; o[2] = 10; o[3] = 0; n = strlen(a->ssid); o[4] = 0; o[5] = n; memcpy(o + 6, a->ssid, n); n += 6;
	n += rates(g, o + n); if (*a->psk) n += up_rsn(o + n);
	n += abilities(g, o + n, 0); memcpy(o + n, "\xdd\x07\0\x50\xf2\2\0\1\0", 9); n += 9; mgmt(UP, 0, up->mac, o, n);
}
/* The device's own address: the controller knows it, and another one would be a second device with the same IP address to it. Our first network on 2.4 GHz takes another meanwhile, see ap_start */
static void up_addr(void) { u8 *m = bss[UP].mac; memcpy(m, my_mac, 6); if (band[0].n && !memcmp(bss[0].mac, m, 6)) { m[0] |= 2; m[0] ^= 5 << 2; } }          /* never the same one twice */
void up_probe(int g, const char *ssid)
{
	static u8 o[60]; static const u8 none[6]; u32 n = strlen(ssid); if (!uplink.st || uplink.g != g) { up_addr(); if (!band[g].call) { band[g].call = 1; drv[g].station(bss[UP].mac, none); } }        /* the answer comes to this address */
	o[0] = 0; o[1] = n; memcpy(o + 2, ssid, n); n += 2; n += rates(g, o + n); mgmt_on(g, UP, 0x40, bcast, o, n);
}
/* How to join: AKM 8 where it is offered and we have a password and not only a key, else 2, else 6. caps: of the access point */
static int up_akm(const u8 *re, const u8 *mac, const char *psk, int *caps)
{
	int have = 0, n, l; const u8 *p; *caps = 0; if (!re || (l = re[1]) < 18) return 2;
	p = re + 2;	n = p[6] | p[7] << 8; if (n > 8 || l < 10 + 4 * n) return 2; p += 8 + 4 * n; l -= 8 + 4 * n;
	n = p[0] | p[1] << 8; if (n > 12 || l < 2 + 4 * n) return 2; p += 2; l -= 2 + 4 * n;
	for (; n--; p += 4) if (!memcmp(p, "\0\x0f\xac", 3) && p[3] < 32) have |= 1 << p[3];
	if (l >= 2) *caps = p[0];
	int old = have & (1 << 2 | 1 << 6);
	if (have & 1 << 8 && *caps & PMF_CAN && strlen(psk) < 64 && !(old && !memcmp(nosae, mac, 6))) return 8;
	return have & 1 << 2 || !old ? 2 : 6;
}
void up_join(const struct apnet *n, const u8 *bssid, int chan, int width, const u8 *re)
{
	static int havepmk; struct bss *b = &bss[UP]; int g = chan > 14, caps = 0, akm; if (uplink.st) up_leave("starting over");
	akm = *n->psk ? up_akm(re, bssid, n->psk, &caps) : 0;
	if (strcmp(b->n.ssid, n->ssid) || strcmp(b->n.psk, n->psk)) { havepmk = 0; memset(&upm, 0, sizeof upm); memset(nosae, 0, 6); sae_net_set(&snet[UP], b->n.ssid, 0, 0); }
	if ((akm == 2 || akm == 6) && !havepmk) { if (strlen(n->psk) != 64 || hex2bin(n->psk, b->pmk, 32)) pbkdf2(n->psk, (const u8 *)n->ssid, strlen(n->ssid), b->pmk); havepmk = 1; }
	b->n = *n; uplink.wds = n->wds; up_addr();
	if (akm == 8 && !snet[UP].modes) sae_net_set(&snet[UP], b->n.ssid, b->n.psk, SAE_HNP | SAE_H2E);
	uplink.g = g; if (chan != band[g].chan || width != band[g].width) { band[g].chan = chan; band[g].width = width; drv[g].channel(chan, width); }
	if (band[!g].on) drv[!g].station(0, 0);         /* the address is on one radio at a time */
	band[0].call = band[1].call = 0; drv[g].station(b->mac, bssid); drv[g].client(WCID(up), bssid, num(UP)); memset(up, 0, sizeof *up); memset(&sp, 0, sizeof sp); memset(&csa, 0, sizeof csa);
	up->used = 1; up->bss = UP; up->akm = akm; memcpy(up->mac, bssid, 6); if (re && re[1] <= 62) { memcpy(up->rsn, re, re[1] + 2); const u8 *x = re + re[1] + 2; if (x[0] == 244) keep_rsnx(sp.rsnx, x); }
	up->pmf = akm && (akm == 8 || caps & PMF_MUST || (akm == 6 && caps & PMF_CAN));                /* where it is optional and SHA-1 is used, the old way is what works everywhere */
	if (akm == 8 && upm.at && now_ms() - upm.at < PMK_LIFE && !memcmp(upm.mac, bssid, 6)) sp.reuse = 1;
	sp.tkip = up->rsn[1] >= 6 && !memcmp(up->rsn + 4, "\0\x0f\xac\2", 4); if (akm) rsne(sp.rsn, sp.tkip ? 2 : 4, akm, 0, up->pmf ? PMF_CAN : 0, sp.reuse ? upm.id : 0);
	uplink.st = UP_AUTH; memcpy(uplink.bssid, bssid, 6); uplink.why = 0; uplink.bad_password = 0; uplink.heard = now_ms(); uptries = 0; up_ask();
}
static void up_sae(struct sae *x, int why)
{
	if (uplink.st != UP_AUTH || memcmp(x->peer, up->mac, 6)) return;
	if (why == SAE_OK) { memcpy(upm.mac, x->peer, 6); memcpy(upm.pmk, x->pmk, 32); memcpy(upm.id, x->pmkid, 16); upm.at = stamp(); uplink.st = UP_ASSOC; uptries = 0; rsne(sp.rsn, sp.tkip ? 2 : 4, 8, 0, PMF_CAN, upm.id); up_ask(); return; }
	if (why == SAE_WRONG) { uplink.bad_password = 1; up_leave("wrong password"); return; }
	if (why == SAE_REFUSED) logf_("wifi: WPA3 refused with code %d", x->status);
	memcpy(nosae, up->mac, 6); up_leave(why == SAE_REFUSED ? "it refused us" : "it does not answer");
}
/* An empty 4-address frame tells the access point above to treat us as a bridge, as Linux does after joining. */
static void up_bridge(void)
{
	u8 f[30] = { 0x48, 3 }; if (!uplink.wds) return;
	memcpy(f + 4, up->mac, 6); memcpy(f + 10, bss[UP].mac, 6); memcpy(f + 16, up->mac, 6); memcpy(f + 24, bss[UP].mac, 6); DRV(UP)->tx(3, WCID(up), f, 30, DRV(UP)->low, TX_BSS(num(UP)), 0);
}
static void up_done(void) { up->keyed = 1; if (uplink.st == UP_ON) return; up_bridge(); uplink.st = UP_ON; uplink.since = up->since = now_ms(); mat_again(); logf_("wifi: uplink to \"%s\" is up%s, %02x:%02x:%02x:%02x:%02x:%02x channel %d, %d dBm", bss[UP].n.ssid, uplink.wds ? " as UniFi mesh" : "", up->mac[0], up->mac[1], up->mac[2], up->mac[3], up->mac[4], up->mac[5], band[uplink.g].chan, up->rssi); }
void up_send(const u8 *e, u32 n) { if (uplink.st == UP_ON) to_sta(up, e, n); }
void ap_away(int g, int on)
{
	if (uplink.st == UP_ON && uplink.g == g) { u8 f[24] = { 0x48, on ? 0x11 : 1 }; memcpy(f + 4, up->mac, 6); memcpy(f + 10, bss[UP].mac, 6); memcpy(f + 16, up->mac, 6); drv[g].tx(3, WCID(up), f, 24, drv[g].low, TX_BSS(num(UP)), 0); }    /* it keeps our packets meanwhile */
	band[g].away = on; drv[g].away(on); if (on) return;
	for (struct sta *s = sta; s <= up; s++) if (s->keyed && band_of(s->bss) == g) { if (!s->ps) wake(s); else if (drv[g].holds) hand_on(s); }
}
static void up_answer(int info, const u8 *nonce, const u8 *kd, int kn)
{
	static u8 e[14 + 99 + 64]; u8 *k = e + 18, m[20]; int n = 95 + kn;
	memset(e, 0, sizeof e); memcpy(e, up->mac, 6); memcpy(e + 6, bss[UP].mac, 6); e[12] = 0x88; e[13] = 0x8e; e[14] = 1; e[15] = 3; e[17] = n; info |= kver(up->akm);
	k[0] = 2; k[1] = info >> 8; k[2] = info; for (int i = 0; i < 8; i++) k[5 + i] = sp.replay >> (56 - 8 * i);
	if (nonce) memcpy(k + 13, nonce, 32);
	k[94] = kn; if (kn) memcpy(k + 95, kd, kn);
	kmic(up->akm, sp.tk, e + 14, 4 + n, m); memcpy(k + 77, m, 16); data(3, UP, up, e, 18 + n, 0, !up->keyed); upat = now_ms();
}
static void up_eapol(const u8 *p, u32 n)
{
	static u8 c[600], d[400]; const u8 *k = p + 4, *g = 0, *ig = 0; u8 m[20], w[176], a[16], b[16]; u64 rp = 0; int gid = 0;
	if (n < 99 || p[1] != 3 || uplink.st < UP_KEYS || !*bss[UP].n.psk) return;
	u32 l = 4 + (p[2] << 8 | p[3]), info = k[1] << 8 | k[2], kn = k[93] << 8 | k[94];
	if (l > n || l < 99 || l > sizeof c || kn > l - 99 || k[0] != 2 || (info & 0x87) != 0x80u + kver(up->akm)) return;          /* the agreed type, wants an answer */
	for (int i = 0; i < 8; i++) rp = rp << 8 | k[5 + i];
	if (sp.any && rp <= sp.replay) return;
	if (info & 8 && !(info & 0x100)) {      /* first message */
		if (!sp.m2 || memcmp(sp.anonce, k + 13, 32)) { memcpy(sp.anonce, k + 13, 32); rnd(sp.snonce, 32); ptk_of(up->akm, upmk(), up->mac, bss[UP].mac, sp.anonce, sp.snonce, sp.tk); sp.put = 0; }
		u8 o[64]; sp.m2 = 1; sp.replay = rp; up_answer(0x108, sp.snonce, o, up_rsn(o)); return;
	}
	if (!sp.m2 || !(info & 0x100)) return;
	memcpy(c, p, l); memset(c + 81, 0, 16); kmic(up->akm, sp.tk, c, l, m); if (!same(m, k + 77, 16)) return;
	sp.any = 1; sp.replay = rp;
	if (!(info & 0x1000) || kn < 24 || kn & 7 || kn > sizeof d) return;
	aes_key(sp.tk + 16, w); memcpy(a, k + 95, 8); memcpy(d, k + 103, kn - 8);
	for (int j = 5, q = kn / 8 - 1, t = 6 * q; j >= 0; j--) for (int i = q; i > 0; i--, t--) { a[7] ^= t; a[6] ^= t >> 8; memcpy(a + 8, d + 8 * (i - 1), 8); aes_dec(w, a, b); memcpy(a, b, 8); memcpy(d + 8 * (i - 1), b + 8, 8); }
	for (int i = 0; i < 8; i++) if (a[i] != 0xa6) return;
	const u8 *end = d + kn - 8, *r = ie(d, end, 48);
	for (const u8 *v = d; (v = ie(v, end, 221)); v += 2 + v[1]) if (v[1] == (sp.tkip ? 38 : 22) && !memcmp(v + 2, "\0\x0f\xac\1", 4)) { g = v + 8; gid = v[6] & 3; } else if (v[1] == 28 && !memcmp(v + 2, "\0\x0f\xac\x9", 4)) ig = v;
	if (info & 8) {
		if (up->rsn[0] && (!r || r[1] != up->rsn[1] || memcmp(r, up->rsn, r[1] + 2))) { up_leave("its security details do not match its beacon"); return; }
		if (up->akm == 8 && !same_rsnx(sp.rsnx, ie(d, end, 244))) { up_leave("its security details do not match its beacon"); return; }       /* somebody may have hidden the better way from us */
		if (up->pmf && !ig) { up_leave("it promised protected management frames and gave no key for them"); return; }
		if (!g) { up_leave("it uses an older mixed security type that is not supported"); return; }
		up_answer(0x308, 0, 0, 0);
		if (!sp.put) { sp.put = 1; up->pn = 0; memset(up->rpn, 0, sizeof up->rpn); DRV(UP)->key(WCID(up), 0, sp.tk + 32); }        /* a repeated message must not reset the counters */
	} else { if (!up->keyed) return; up_answer(0x300, 0, 0, 0); }
	if (ig && up->pmf) bip_from_kde(&sp.igtk[ig[6] & 1], ig, end - ig);
	if (g && sp.tkip) { if (!(sp.ghave >> gid & 1) || memcmp(sp.gw[gid], g, TKIP_KEY)) { memcpy(sp.gw[gid], g, TKIP_KEY); sp.gpn[gid] = tkip_start(k + 61); sp.ghave |= 1 << gid; } }
	else if (g) { static u8 last[4][16]; if (!(sp.ghave >> gid & 1) || memcmp(last[gid], g, 16)) { memcpy(last[gid], g, 16); aes_key(g, sp.gw[gid]); sp.gpn[gid] = 0; sp.ghave |= 1 << gid; } }
	if (info & 8) up_done();
}
/* broadcasts from above: one key for all, so the hardware's per-client table does not have it. Leaves a frame without security header. */
static int up_group(const u8 **fp, u32 *np)
{
	static u8 o[1700] __attribute__((aligned(4))); const u8 *f = *fp, *c; u32 h = f[0] & 0x80 ? 26 : 24, n = *np; u8 t[8];
	if (!(f[1] & 0x40) || n < h + 8 + 8 + 8 || n > sizeof o || !(f[h + 3] & 0x20)) return 0;
	int id = f[h + 3] >> 6; const u8 *w = sp.gw[id]; u64 pn = 0; if (!(sp.ghave >> id & 1)) return 0;
	if (sp.tkip) {
		static u32 said; int l = tkip_open(w, &sp.gpn[id], f, h, n, o); if (l >= 0) { o[1] &= ~0x40; *fp = o; *np = h + l; return 1; }
		if (l == TKIP_FORGED && (!said || now_ms() - said > 60000)) { said = stamp(); logf_("wifi: broadcast from above with a wrong check value dropped"); }
		return 0;
	}
	const u8 pb[6] = { f[h + 7], f[h + 6], f[h + 5], f[h + 4], f[h + 1], f[h] }; for (int i = 0; i < 6; i++) pn = pn << 8 | pb[i];
	if (pn <= sp.gpn[id]) return 0;
	u32 l = n - h - 16; c = f + h + 8; memcpy(o, f, h); o[1] &= ~0x40;
	ccm(w, f, h, pb, 1, c, l, o + h, t); if (!same(t, c + l, 8)) return 0;
	sp.gpn[id] = pn; *fp = o; *np = h + l; return 1;
}
static void up_frame(const u8 *f, u32 n, const struct rxinfo *r)
{
	int ty = f[0] & 0xfc, g = uplink.g, ch = band[g].chan; const u8 *e = f + n, *q;
	uplink.heard = now_ms();
	if (ty == 0x80 || ty == 0x50) {
		signal(up, r->rssi, 16); if (ty != 0x80 || n < 36) return;
		if ((q = ie(f + 36, e, 3)) && !g && q[1] == 1 && q[2] != ch && !(csa.done && now_ms() - csa.done < 3000)) { up_leave("it moved to another channel"); return; }
		int to = 0, in = 0; if ((q = ie(f + 36, e, 37)) && q[1] >= 3) { to = q[3]; in = q[4]; } else if ((q = ie(f + 36, e, 60)) && q[1] >= 4) { to = q[4]; in = q[5]; }
		if (!to || to == ch) return;
		if ((to > 14) != g || (g ? to < 36 || to > 165 : to > 13)) { up_leave("it is about to change its channel"); return; }
		csa.ch = to; csa.at = now_ms() + in * (f[32] | f[33] << 8); return;      /* go along when it goes, not before: until then it is still here */
	}
	if (memcmp(f + 4, bss[UP].mac, 6) && !(f[4] & 1)) return;
	if (ty == 0xb0 && n >= 30 && f[24] == 3 && up->akm == 8) { sae_in(&snet[UP], bss[UP].mac, up->mac, f + 24, n - 24); return; }
	if (ty == 0xb0 && uplink.st == UP_AUTH && (up->akm != 8 || sp.reuse) && n >= 30 && !f[24] && f[26] == 2) { if (f[28] | f[29]) up_leave("it refused us"); else { uplink.st = UP_ASSOC; uptries = 0; up_ask(); } return; }
	if ((ty == 0x10 || ty == 0x30) && uplink.st == UP_ASSOC && n >= 30) {
		if (f[26] == 53 && !f[27] && sp.reuse) { memset(&upm, 0, sizeof upm); sp.reuse = 0; uplink.st = UP_AUTH; uptries = 0; up_ask(); return; }         /* it forgot us: the long way */
		if (f[26] == 30 && !f[27] && (q = ie(f + 30, e, 56)) && q[1] == 5 && q[2] == 3) { u32 w = q[3] | q[4] << 8; upat = now_ms() + (w > 3000 ? 3000 : w); return; }        /* it asks our old connection first whether it is still there */
		if (f[26] | f[27]) { logf_("wifi: refused with code %d", f[26] | f[27] << 8); up_leave("it refused us"); return; }
		up->assoc = 1; up->aggat = now_ms(); up->rssi = r->rssi; for (const u8 *v = f + 30; (v = ie(v, e, 221)); v += 2 + v[1]) if (v[1] >= 7 && !memcmp(v + 2, "\0\x50\xf2\2", 4)) up->wmm = 1;
		learn(up, f + 30, e);
		speed(up); up_bridge(); uplink.st = UP_KEYS; upat = now_ms(); if (!*bss[UP].n.psk) up_done();
		return;
	}
	if (ty == 0xa0 || ty == 0xc0 || ty == 0xd0) {
		if (f[4] & 1) { if (up->pmf && up->keyed) { if (!bip_ok(sp.igtk, 2, f, n)) return; n -= BIP_ROOM; } }
		else if (!believed(up, &f, &n, r)) { if (ty != 0xd0 && !(f[1] & 0x40) && n >= 26 && (f[24] == 6 || f[24] == 7) && !up->sq) sa_ask(up); return; }          /* maybe it restarted and knows no keys any more */
	}
	if (ty == 0xa0 || ty == 0xc0) {
		if (uplink.st == UP_KEYS && sp.m2 && up->akm != 8) { uplink.bad_password = 1; up_leave("wrong password"); return; }
		uplink.st = uplink.st == UP_ON ? UP_ON : UP_AUTH; up_leave("it ended the connection"); return;
	}
	if (ty == 0xd0) { if (up->assoc && !(f[4] & 1)) action(up, f + 24, n - 24); return; }
	if ((ty & 0x0c) != 8 || !(f[1] & 2) || !up->assoc) return;
	/* over 4 addresses a broadcast comes to us alone; the copy for ordinary clients would be a second one */
	if (uplink.wds ? f[4] & 1 : f[1] & 1) return;
	speed(up); if (!(f[4] & 1)) up->rxrate = rate_of(g, r);
	data_in(up, f, n, r);
}
static u32 later(u32 x, u32 gap, u32 t) { return (int32_t)(t - x) <= 0 ? x : t - x < gap ? t : x + gap; }
static void up_tick(void)
{
	static u32 last; u32 t = now_ms(), gap = t - last; struct band *w = &band[uplink.g]; last = t; if (!uplink.st) return;
	/* a 5 GHz chip that does not answer can stop everything for seconds: time in which nobody listened says nothing about the network above */
	if (gap > 500) { uplink.heard = later(uplink.heard, gap, t); upat = later(upat, gap, t); }
	if (uplink.st == UP_AUTH && up->akm == 8 && !sp.reuse) { if (t - upat > 15000) up_leave("it does not answer"); return; }
	if (uplink.st == UP_AUTH || uplink.st == UP_ASSOC) { if ((int32_t)(t - upat) > 200) { if (uptries > 6) up_leave("it does not answer"); else up_ask(); } return; }
	if (uplink.st == UP_KEYS) { if (t - upat > 4000) { int pw = sp.m2 && up->akm != 8; if (pw) uplink.bad_password = 1; up_leave(pw ? "wrong password" : "no key exchange"); } return; }
	if (csa.ch && (int32_t)(t - csa.at) >= 0) { w->chan = csa.ch; if (csa.ch == 165) w->width = 20; csa.ch = 0; csa.done = stamp(); uplink.heard = t; logf_("wifi: the network above moves to channel %d, going along", w->chan); if (!w->away) DRV(UP)->channel(w->chan, w->width); }
	if (sa_silent(up)) { up_leave("it does not know us any more"); return; }
	if (t - uplink.heard > 6000 && !w->away) { up_leave("out of range or switched off"); return; }
	if (up->ht && !w->away && ((!up->agg && (int32_t)(t - up->aggat) >= 0 && up->txp > 20) || (up->agg == 1 && t - up->aggat > 2000))) ask_agg(up);
}
void ap_frame(int g, const u8 *f, u32 n, const struct rxinfo *r)
{
	int b, b0 = g * NBSS, b1 = b0 + band[g].n, ty = f[0] & 0xfc; const u8 *e = f + n; struct sta *s; static u8 o[400];
	if ((f[0] & 3) || band[g].away) return;
	if (uplink.st && uplink.g == g && n >= 24 && ty != 0xa4 && ty != 0x84 && !memcmp(f + 10, up->mac, 6)) { up_frame(f, n, r); return; }
	if (ty == 0x84 && uplink.st && uplink.g == g && n >= 20 && !memcmp(f + 10, up->mac, 6)) { struct ba *x = ba_find(up, f[17] >> 4); if (x) { int sn = (f[18] | f[19] << 8) >> 4; if (((sn - x->head) & 4095) < 2048) ba_to(x, sn); } return; }
	if (b0 == b1) return;
	if (ty == 0xa4) {       /* a sleeping client fetches one packet */
		struct pkt *p; if (n >= 16 && (s = find(f + 10)) && s->ps && s->keyed && band_of(s->bss) == g && !memcmp(f + 4, bss[s->bss].mac, 6) && (p = pop(&s->q))) { s->qn--; data(3, s->bss, s, p->b, p->n, s->qn > 0, 0); pk_free(p); if (s->sq) { s->ps = 0; sa_ask(s); s->ps = 1; } }
		return;
	}
	if (ty == 0x84) { struct ba *x; if (n >= 20 && (s = find(f + 10)) && (x = ba_find(s, f[17] >> 4))) { int sn = (f[18] | f[19] << 8) >> 4; if (((sn - x->head) & 4095) < 2048) ba_to(x, sn); } return; }
	if (n < 24) return;
	if (ty == 0x40) {       /* who is there? */
		const u8 *q = ie(f + 24, e, 0); if (!q) return;
		for (b = b0; b < b1; b++) {
			u32 l = strlen(bss[b].n.ssid); int named = q[1] == l && !memcmp(q + 2, bss[b].n.ssid, l);
			if ((q[1] || bss[b].n.hide) && !named) continue;
			mgmt(b, 0x50, f + 10, o, describe(b, o, 0));
		}
		return;
	}
	for (b = b0; b < b1 && memcmp(f + 4, bss[b].mac, 6); b++) ;
	if (b == b1 || (f[10] & 1)) return;
	s = find(f + 10);
	if (s && band_of(s->bss) == g) { s->seen = now_ms(); signal(s, r->rssi, 8); }
	if (ty == 0xb0) {       /* authentication: open system, or SAE for WPA3 */
		if (n < 30 || f[1] & 0x40 || f[25] || (f[24] && f[24] != 3)) return;
		if (ap_blocked(f + 10)) { tally[b].refused++; logf_("wifi: blocked client refused"); return; }
		if (f[24]) { w_try(f + 10, b, r->rssi); sae_in(&snet[b], bss[b].mac, f + 10, f + 24, n - 24); return; }
		if (f[26] != 1) return;
		if ((s = again(b, f + 10, r->rssi))) { s->sae = 0; w_auth(s->mac, b, r->rssi); } else w_bad(f + 10, b, 1);
		o[0] = o[1] = 0; o[2] = 2; o[3] = 0; o[4] = s ? 0 : 17; o[5] = 0; mgmt(b, 0xb0, f + 10, o, 6); return;
	}
	if (ty == 0x00 || ty == 0x20) {         /* (re)association */
		u32 h = ty ? 34 : 28, st = 0; const u8 *q, *w; if (n < h) return;
		if (!s || s->bss != b) { o[0] = 6; o[1] = 0; mgmt(b, 0xc0, f + 10, o, 2); return; }
		q = ie(f + h, e, 0); w = ie(f + h, e, 48);
		if (!q || q[1] != strlen(bss[b].n.ssid) || memcmp(q + 2, bss[b].n.ssid, q[1])) return;
		if (f[1] & 0x40) return;
		if (s->pmf && s->keyed) {               /* somebody wants its place: only when it does not answer */
			if (!s->gone) {
				if (!s->sq) sa_ask(s);
				o[0] = 0x11; o[1] = g ? 0 : 4; o[2] = 30; o[3] = o[4] = 0; o[5] = 0xc0; u32 l = 6 + rates(g, o + 6); memcpy(o + l, "\x38\5\3\xe8\3\0\0", 7); mgmt(b, ty ? 0x30 : 0x10, f + 10, o, l + 7); return;
			}
			int sae = s->sae; drop(s, 0, "joining again"); if (!(s = slot(b, f + 10, r->rssi))) return; s->sae = sae;
		} else if (s->keyed) { drop(s, 0, "joining again"); if (!(s = slot(b, f + 10, r->rssi))) return; }
		const u8 *rx = ie(f + h, e, 244); if (*bss[b].n.psk) st = join_rsn(s, w, rx);
		o[0] = 1 | (*bss[b].n.psk ? 0x10 : 0); o[1] = g ? 0 : 4; o[2] = st; o[3] = 0; int aid = st ? 0 : WCID(s); o[4] = aid; o[5] = 0xc0;
		{ u32 l = 6 + rates(g, o + 6); l += more_ies(g, o + l); mgmt(b, ty ? 0x30 : 0x10, f + 10, o, l); }
		if (st) { if (st == 53) return; w_bad(s->mac, b, 1); logf_("wifi: a client asked for a security type that is not offered (%lu)", (unsigned long)st); return; }
		w_assoc(s); s->assoc = 1; s->aggat = now_ms(); s->keyed = 0; s->ps = 0; s->cls = 0; s->wmm = s->ht = s->vht = s->bw = s->agg = 0; ba_end(s, -1);
		for (const u8 *v = f + h; (v = ie(v, e, 221)); v += 2 + v[1]) if (v[1] >= 7 && !memcmp(v + 2, "\0\x50\xf2\2\0", 5)) s->wmm = 1;
		learn(s, f + h, e);
		speed(s);
		if (!*bss[b].n.psk) { open_port(s); return; }
		memcpy(s->rsn, w, w[1] + 2); keep_rsnx(s->rsnx, rx); rnd(s->anonce, 32); s->replay = 0; s->hs = 1; s->tries = 0; hs_send(s); return;
	}
	if (ty == 0xa0 || ty == 0xc0 || ty == 0xd0) {
		if (!s || s->bss != b || !believed(s, &f, &n, r)) return;
		if (ty != 0xd0) drop(s, 0, "said goodbye"); else if (s->assoc) action(s, f + 24, n - 24);
		return;
	}
	if ((ty & 0x0c) != 8 || (f[1] & 3) != 1) return;
	if (!s || !s->assoc || s->bss != b) { static u32 last; if (now_ms() - last > 100) { last = now_ms(); o[0] = 7; o[1] = 0; mgmt(b, 0xc0, f + 10, o, 2); } return; }
	speed(s); s->rxrate = rate_of(g, r);
	if (f[1] & 0x10) s->ps = 1; else if (s->ps) wake(s);
	data_in(s, f, n, r);
}
void ap_tick(void)
{
	u32 t = now_ms(); w_tick(); ba_tick(); up_tick(); sae_tick(); EACH_BSS(b) gk_tick(b);
	for (u32 i = 0; i < sizeof pmks / sizeof *pmks; i++) if (pmks[i].at && t - pmks[i].at > PMK_LIFE) memset(&pmks[i], 0, sizeof *pmks);
	for (struct sta *s = sta; s < sta + NSTA; s++) {
		if (!s->used || away_of(s->bss)) continue;     /* it cannot hear us now, nor we it */
		if (s->assoc && (s->hs == 1 || s->hs == 3) && t - s->at > 1000) { if (++s->tries > 3) w_bad(s->mac, s->bss, 0), drop(s, 15, s->hs == 1 ? "no valid answer to the password check" : "password check not finished"); else hs_send(s); }
		else if (s->hs == 5 && s->keyed && !away_of(s->bss) && t - s->at > 1000) { if (++s->tries > 8) drop(s, 16, "did not take the new group key"); else hs_send(s); }
		else if (sa_silent(s)) s->gone = 1;
		else if (s->keyed && s->ht && !s->ps && ((!s->agg && (int32_t)(t - s->aggat) >= 0 && s->txp > 20) || (s->agg == 1 && t - s->aggat > 2000))) ask_agg(s);
		else if (t - s->seen > (s->assoc ? 600000u : 5000u)) drop(s, s->assoc ? 4 : 0, "silent");
	}
}
/* the networks of one radio, new; the other radio and its clients are left alone */
void ap_start(int g, const struct apnet *a, int count, int chan, int width)
{
	const u8 *m[NBSS]; static const u8 leaving[2] = { 3, 0 }; const struct drv *d = &drv[g]; int b0 = g * NBSS;
	for (int i = 0; i < NSTA; i++) if (sta[i].used && band_of(sta[i].bss) == g) drop(&sta[i], 3, "network settings changed");
	for (int b = b0; b < b0 + band[g].n; b++) { if (bss[b].n.pmf) mgmt(b, 0xc0, bcast, leaving, 2); struct pkt *p; while ((p = pop(&bss[b].q))) pk_free(p); }        /* also for those we have forgotten */
	for (int b = b0; b < b0 + NBSS; b++) sae_net_set(&snet[b], bss[b].n.ssid, 0, 0);
	band[g].n = 0; d->ap(m, 0, 100);        /* no beacons while the list is being rebuilt: key derivation polls the radio */
	for (u32 i = 0; i < sizeof pmks / sizeof *pmks; i++) if (pmks[i].b / NBSS == g) memset(&pmks[i], 0, sizeof *pmks);
	memset(bss + b0, 0, NBSS * sizeof *bss); if (chan != band[g].chan || width != band[g].width) d->channel(chan, width);
	band[g].chan = chan; band[g].width = width; if (count > NBSS) count = NBSS;
	for (int i = 0; i < count; i++) {
		/* the addresses of one radio differ only in bits 2-5 of the first byte: more its address filter may not manage */
		struct bss *x = &bss[b0 + i]; x->n = a[i]; memcpy(x->mac, my_mac, 6); if (b0 + i || wan_air) { x->mac[0] |= 2; x->mac[0] ^= (b0 + i ? g * 8 + i : 5) << 2; }
		if (*a[i].psk && a[i].sae != 2) {
			struct bss *y = 0; EACH_BSS(k) if (bss[k].n.sae != 2 && !strcmp(bss[k].n.ssid, a[i].ssid) && !strcmp(bss[k].n.psk, a[i].psk)) y = &bss[k];
			if (y) memcpy(x->pmk, y->pmk, 32); else pbkdf2(a[i].psk, (const u8 *)a[i].ssid, strlen(a[i].ssid), x->pmk);        /* the same on the other band: a second of work saved */
		}
		rnd(x->gtk, 16); rnd(x->igtk.key, 16); x->igtk.id = 4; x->kid = 1; x->gkat = now_ms();
		u8 *f = x->beacon; f[0] = 0x80; memcpy(f + 4, bcast, 6); memcpy(f + 10, x->mac, 6); memcpy(f + 16, x->mac, 6);
		x->bn = 24 + describe(b0 + i, f + 24, 1); m[i] = x->mac;
	}
	if (count) d->ap(m, count, 100);
	for (int i = 0; i < count; i++) if (*a[i].psk) d->key(126 - i, 1, bss[b0 + i].gtk);
	for (int i = 0; i < count; i++) if (a[i].sae) sae_net_set(&snet[b0 + i], bss[b0 + i].n.ssid, bss[b0 + i].n.psk, SAE_HNP | SAE_H2E);
	band[g].n = count;
}
