/* SPDX-License-Identifier: GPL-2.0-or-later */
/* after IEEE 802.11-2012, 11.4.2 */
#include "tkip.h"
#include "../agent/proto.h"
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;

static u16 le16(const u8 *p) { return p[0] | p[1] << 8; }
static u32 le32(const u8 *p) { return p[0] | p[1] << 8 | p[2] << 16 | (u32)p[3] << 24; }
static u32 rol(u32 v, int n) { return v << n | v >> (32 - n); }
static u16 ror1(u16 v) { return v >> 1 | v << 15; }
static u16 sb(u8 x) { u8 s = aes_sub(x), d = s << 1 ^ (s >> 7) * 0x1b; return d << 8 | (d ^ s); }        /* the standard's table is AES' in disguise */
static u16 mix(u16 v) { u16 h = sb(v >> 8); return sb(v) ^ (u16)(h << 8 | h >> 8); }
void tkip_mix(const u8 tk[16], const u8 ta[6], u64 tsc, u8 key[16])
{
	u16 p[6] = { tsc >> 16, tsc >> 32, le16(ta), le16(ta + 2), le16(ta + 4) }, lo = tsc;
	for (int i = 0; i < 8; i++) { const u8 *t = tk + 2 * (i & 1); for (int k = 0; k < 5; k++) p[k] += mix(p[(k + 4) % 5] ^ le16(t + 4 * (k & 3))); p[4] += i; }
	p[5] = p[4] + lo;
	for (int k = 0; k < 6; k++) p[k] += mix(p[(k + 5) % 6] ^ le16(tk + 2 * k));
	for (int k = 0; k < 6; k++) p[k] += ror1(p[(k + 5) % 6] ^ (k < 2 ? le16(tk + 12 + 2 * k) : 0));
	key[0] = lo >> 8; key[1] = (lo >> 8 | 0x20) & 0x7f; key[2] = lo; key[3] = (p[5] ^ le16(tk)) >> 1;
	for (int k = 0; k < 6; k++) { key[4 + 2 * k] = p[k]; key[5 + 2 * k] = p[k] >> 8; }
}
static void mic_word(u32 *l, u32 *r, u32 w)
{
	*l ^= w; *r ^= rol(*l, 17); *l += *r; *r ^= (*l & 0xff00ff) << 8 | (*l >> 8 & 0xff00ff); *l += *r;
	*r ^= rol(*l, 3); *l += *r; *r ^= rol(*l, 30); *l += *r;
}
static int mic_ok(const u8 *k, const u8 *f, u32 h, const u8 *d, u32 n)          /* Michael over addresses, priority and payload; it stands behind the payload */
{
	u32 l = le32(k), r = le32(k + 4), i = 0; u8 a[16] = { 0 }, e[8] = { 0 };
	memcpy(a, f + 4, 6); memcpy(a + 6, f + 16, 6); if (h == 26) a[12] = f[24] & 15;
	for (; i < 16; i += 4) mic_word(&l, &r, le32(a + i));
	for (i = 0; i + 4 <= n; i += 4) mic_word(&l, &r, le32(d + i));
	memcpy(e, d + i, n - i); e[n - i] = 0x5a; mic_word(&l, &r, le32(e)); mic_word(&l, &r, 0);
	return !((l ^ le32(d + n)) | (r ^ le32(d + n + 4)));
}
u64 tkip_start(const u8 c[8])
{
	/* some routers send this counter in the wrong byte order; believing it would shut out every broadcast */
	if ((c[5] && !c[0]) || c[6] || c[7]) return 0;
	u64 v = le32(c) | (u64)le16(c + 4) << 32; return v ? v + 1 : 0;         /* a new key may begin with number 0 */
}
int tkip_open(const u8 *key, u64 *next, const u8 *f, u32 h, u32 n, u8 *o)
{
	static const u32 crc[16] = { 0, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c, 0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c, 0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c };
	u8 s[256], k[16]; const u8 *v = f + h, *c = v + 8; u32 l, x = ~0u;
	if (n < h + 20 || !(v[3] & 0x20) || (h == 26 && f[24] & 0x80)) return TKIP_BAD;         /* TKIP has no aggregates, and nothing protects that bit */
	u64 tsc = (u64)le32(v + 4) << 16 | v[0] << 8 | v[2]; if (tsc < *next) return TKIP_BAD;
	tkip_mix(key, f + 10, tsc, k); memcpy(o, f, h); o += h; l = n - h - 8;
	for (int i = 0; i < 256; i++) s[i] = i;
	for (int i = 0, j = 0; i < 256; i++) { u8 t = s[i]; j = (j + t + k[i & 15]) & 255; s[i] = s[j]; s[j] = t; }
	u8 a = 0, b = 0; for (u32 i = 0; i < l; i++) { u8 t = s[++a]; b += t; s[a] = s[b]; s[b] = t; o[i] = c[i] ^ s[(u8)(s[a] + t)]; }
	l -= 4; for (u32 i = 0; i < l; i++) { x ^= o[i]; x = x >> 4 ^ crc[x & 15]; x = x >> 4 ^ crc[x & 15]; }
	if (~x != le32(o + l)) return TKIP_BAD;
	/* The number is used up even if the check fails: Michael is weak, so a forger gets one guess for each packet the router really sent. */
	*next = tsc + 1; l -= 8; return mic_ok(key + 16, f, h, o, l) ? (int)l : TKIP_FORGED;
}
