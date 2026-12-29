/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A station may only send under its own address. In the extender role every device behind us therefore appears upstream with our
 * address; answers find their way back by IP address (IPv4, IPv6), as in other extenders. */
#include "net.h"
#include "ap.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define N 160
static struct { u8 ip[16], mac[6], v6, say; u32 at, next; } t[N];      /* say: times it is still to be announced; next: when */
static void key(u8 k[16], const u8 *ip, int v6) { if (v6) memcpy(k, ip, 16); else { memset(k, 0, 12); memcpy(k + 12, ip, 4); } }
/* wait: how long until the devices above are told, see mat_tick */
static void learn(const u8 *ip, int v6, const u8 *mac, u32 wait)
{
	u8 k[16]; int o = 0, z = 0; key(k, ip, v6); for (int i = 0; i < 16; i++) z |= k[i];
	if (!z || k[0] == 255 || mac[0] & 1) return;
	if (!v6 && lease.ok && !memcmp(ip, lease.ip, 4) && memcmp(mac, my_mac, 6)) return;      /* our own address is ours */
	for (int i = 0; i < N; i++) { if (t[i].at && !memcmp(t[i].ip, k, 16)) { o = i; break; } if (!t[i].at || (t[o].at && (int32_t)(t[i].at - t[o].at) < 0)) o = i; }
	if (!t[o].at || memcmp(t[o].ip, k, 16) || memcmp(t[o].mac, mac, 6)) { t[o].say = 3; t[o].next = now_ms() + wait; }
	memcpy(t[o].ip, k, 16); memcpy(t[o].mac, mac, 6); t[o].v6 = v6; t[o].at = now_ms() | 1;
}
static const u8 *look(const u8 *ip, int v6)
{
	static int last; u8 k[16]; key(k, ip, v6);
	if (t[last].at && !memcmp(t[last].ip, k, 16)) return t[last].mac;
	for (int i = 0; i < N; i++) if (t[i].at && !memcmp(t[i].ip, k, 16)) { last = i; return t[i].mac; }
	return 0;
}
static u32 g16(const u8 *p) { return p[0] << 8 | p[1]; }
/* one's complement checksum after changing 6 bytes at an even place */
static void swap(u8 *ck, u8 *at, const u8 *mac) { u32 s = ~g16(ck) & 0xffff; for (int i = 0; i < 6; i += 2) s += (~g16(at + i) & 0xffff) + g16(mac + i); while (s >> 16) s = (s & 0xffff) + (s >> 16); s = ~s; ck[0] = s >> 8; ck[1] = s; memcpy(at, mac, 6); }
/* towards the access point above */
void mat_up(u8 *f, u32 n, const u8 *me)
{
	u8 src[6]; u32 et = g16(f + 12); memcpy(src, f + 6, 6); memcpy(f + 6, me, 6);
	if (et == 0x806 && n >= 42) { learn(f + 28, 0, src, 0); memcpy(f + 22, me, 6); }
	else if (et == 0x800 && n >= 34) {
		learn(f + 26, 0, src, 500); u32 h = 14 + (f[14] & 15) * 4;
		if (f[23] == 17 && !(g16(f + 20) & 0x1fff) && n >= h + 8 + 44 && g16(f + h + 2) == 67) { f[h + 18] |= 0x80; f[h + 6] = f[h + 7] = 0; }        /* DHCP answers as a broadcast, please */
	} else if (et == 0x86dd && n >= 54) {
		learn(f + 22, 1, src, 500); u8 *i = f + 54; u32 l = g16(f + 18), o = 0;
		if (f[20] != 58 || l < 8 || l > n - 54) return;
		if (i[0] == 133) o = 8; else if (i[0] == 134) o = 16; else if (i[0] == 135 || i[0] == 136) o = 24; else return;
		if (o == 24 && l >= 24 && (i[0] == 136 || !memcmp(f + 22, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16))) learn(i + 8, 1, src, 1500);        /* its own address; in an ordinary question it is the one looked for */
		for (; o + 8 <= l && i[o + 1]; o += i[o + 1] * 8) if ((i[o] == 1 || i[o] == 2) && i[o + 1] == 1) swap(i + 2, i + o + 2, me);
	}
}
/* from the access point above; 0 = nobody here */
int mat_down(u8 *f, u32 n)
{
	u32 et = g16(f + 12); const u8 *m = 0; if (f[0] & 1) return 1;
	if (et == 0x806 && n >= 42) { if ((m = look(f + 38, 0))) memcpy(f + 32, m, 6); }
	else if (et == 0x800 && n >= 34) {
		u32 h = 14 + (f[14] & 15) * 4; m = look(f + 30, 0);
		if (f[23] == 17 && n >= h + 8 + 34 && g16(f + h + 2) == 68 && g16(f + h) == 67) m = f + h + 8 + 28;
	} else if (et == 0x86dd && n >= 54) m = look(f + 38, 1);
	if (!m || m[0] & 1) return 0;
	memmove(f, m, 6); return 1;
}
/* ---- telling the network above where a device is ----
 * Everybody there remembers which address (MAC) an IP address has, the gateway above all. Behind us it is ours, at any other access point the
 * device's own: after a move the answers go to the wrong place until that memory runs out. And some access points answer or drop ARP questions
 * themselves (UniFi "Proxy ARP"), so the gateway may never find out by asking. An address only seen in ordinary traffic waits a moment first:
 * a device fresh from another network may still use its old one. */
static void tell(const u8 *ip, int v6, const u8 *mac, const u8 *to)     /* to 0 = everybody */
{
	u8 f[86]; const u8 *me = bss[UP].mac; memset(f, 0, sizeof f); memcpy(f + 6, me, 6);
	if (!v6) {      /* a question about its own address, or an answer nobody asked for */
		if (to) memcpy(f, to, 6); else memset(f, 255, 6);
		memcpy(f + 12, "\x08\x06\0\1\x08\0\6\4\0", 9); f[21] = to ? 2 : 1; memcpy(f + 22, mac, 6); memcpy(f + 28, ip + 12, 4);
		if (to) { memcpy(f + 32, to, 6); memcpy(f + 38, lease.gw, 4); } else memcpy(f + 38, ip + 12, 4);
		up_send(f, 60); return;
	}
	memcpy(f, "\x33\x33\0\0\0\1", 6); memcpy(f + 12, "\x86\xdd\x60\0\0\0\0\x20\x3a\xff", 10); memcpy(f + 22, ip, 16); f[38] = 255; f[39] = 2; f[53] = 1;
	u8 *i = f + 54; i[0] = 136; i[4] = 0x20; memcpy(i + 8, ip, 16); i[24] = 2; i[25] = 1; memcpy(i + 26, mac, 6);         /* neighbour advertisement, replaces what is known */
	u32 s = 32 + 58; for (int k = 22; k < 86; k += 2) s += g16(f + k);
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	s = ~s; i[2] = s >> 8; i[3] = s; up_send(f, 86);
}
static int near_us(int i) { if (t[i].v6) return 1; int d = 0; for (int k = 0; k < 4; k++) d |= (t[i].ip[12 + k] ^ lease.ip[k]) & lease.mask[k]; return lease.ok && !d && memcmp(t[i].ip + 12, lease.gw, 4); }
static int ours(int i) { return !memcmp(t[i].mac, my_mac, 6); }
#define MAT (wan_air && !uplink.wds && uplink.st == UP_ON)
void mat_tick(void)     /* three times to everybody, then to the gateway alone while the device is active: its memory lasts about 30 s */
{
	static u32 last; u32 w = now_ms(); if (w - last < 100 || !MAT) return;
	last = w;
	for (int i = 0; i < N; i++) {
		if (!t[i].at || ours(i) || (int32_t)(w - t[i].next) < 0) continue;
		if (t[i].say) { t[i].say--; t[i].next = w + (t[i].say == 2 ? 1000 : t[i].say ? 3000 : 20000); if (near_us(i)) tell(t[i].ip, t[i].v6, bss[UP].mac, 0); continue; }
		u8 g[6]; t[i].next = w + 20000; if (!t[i].v6 && w - t[i].at < 60000 && near_us(i) && arp_mac(lease.gw, g)) tell(t[i].ip, 0, bss[UP].mac, g);
	}
}
/* a device comes to us or leaves; away: it is at another access point now, under its own address */
void mat_forget(const u8 *mac, int away)
{
	for (int i = 0; i < N; i++) if (t[i].at && !memcmp(t[i].mac, mac, 6)) { if (away && MAT && near_us(i)) tell(t[i].ip, t[i].v6, mac, 0); memset(&t[i], 0, sizeof t[i]); }
}
void mat_again(void) { for (int i = 0; i < N; i++) if (t[i].at) { t[i].say = 3; t[i].next = now_ms(); if (now_ms() - t[i].at > 60000) memset(&t[i], 0, sizeof t[i]); } }        /* a new link above: tell them all again */
