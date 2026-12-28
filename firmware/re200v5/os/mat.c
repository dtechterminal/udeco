/* SPDX-License-Identifier: GPL-2.0-or-later */
/* A station may only send under its own address. In the extender role every device behind us therefore appears upstream with our
 * address; answers find their way back by IP address (IPv4, IPv6), as in other extenders. */
#include "net.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define N 160
static struct { u8 ip[16], mac[6]; u32 at; } t[N];
static void key(u8 k[16], const u8 *ip, int v6) { if (v6) memcpy(k, ip, 16); else { memset(k, 0, 12); memcpy(k + 12, ip, 4); } }
static void learn(const u8 *ip, int v6, const u8 *mac)
{
	u8 k[16]; int o = 0, z = 0; key(k, ip, v6); for (int i = 0; i < 16; i++) z |= k[i];
	if (!z || k[0] == 255 || mac[0] & 1) return;
	if (!v6 && lease.ok && !memcmp(ip, lease.ip, 4) && memcmp(mac, my_mac, 6)) return;      /* our own address is ours */
	for (int i = 0; i < N; i++) { if (t[i].at && !memcmp(t[i].ip, k, 16)) { o = i; break; } if (!t[i].at || (t[o].at && (int32_t)(t[i].at - t[o].at) < 0)) o = i; }
	memcpy(t[o].ip, k, 16); memcpy(t[o].mac, mac, 6); t[o].at = now_ms() | 1;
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
	if (et == 0x806 && n >= 42) { learn(f + 28, 0, src); memcpy(f + 22, me, 6); }
	else if (et == 0x800 && n >= 34) {
		learn(f + 26, 0, src); u32 h = 14 + (f[14] & 15) * 4;
		if (f[23] == 17 && !(g16(f + 20) & 0x1fff) && n >= h + 8 + 44 && g16(f + h + 2) == 67) { f[h + 18] |= 0x80; f[h + 6] = f[h + 7] = 0; }        /* DHCP answers as a broadcast, please */
	} else if (et == 0x86dd && n >= 54) {
		learn(f + 22, 1, src); u8 *i = f + 54; u32 l = g16(f + 18), o = 0;
		if (f[20] != 58 || l < 8 || l > n - 54) return;
		if (i[0] == 133) o = 8; else if (i[0] == 134) o = 16; else if (i[0] == 135 || i[0] == 136) o = 24; else return;
		if (o == 24 && l >= 24 && (i[0] == 136 || !memcmp(f + 22, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16))) learn(i + 8, 1, src);        /* its own address; in an ordinary question it is the one looked for */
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
