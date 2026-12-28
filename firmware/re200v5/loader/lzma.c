/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Small LZMA decoder (raw stream, known output size, end marker not expected). Every read, write and match is bounded. */
#include "core.h"
#define LCLP_MAX 4
static u16 pr[1846 + (768 << LCLP_MAX)];
static const u8 *in, *inend; static u32 rng, code; static int over;
static void norm(void) { if (rng < 1u << 24) { rng <<= 8; if (in >= inend) { over = 1; code <<= 8; } else code = code << 8 | *in++; } }
static u32 bit(u16 *p)
{
	norm();
	u32 b = (rng >> 11) * *p;
	if (code < b) { rng = b; *p += (2048 - *p) >> 5; return 0; }
	rng -= b; code -= b; *p -= *p >> 5; return 1;
}
static u32 tree(u16 *p, int n) { u32 m = 1; for (int i = n; i--;) m = m << 1 | bit(p + m); return m - (1u << n); }
static u32 rtree(u16 *p, int n) { u32 m = 1, s = 0; for (int i = 0; i < n; i++) { u32 b = bit(p + m); m = m << 1 | b; s |= b << i; } return s; }
static u32 lenx(u16 *p, u32 ps) { if (!bit(p)) return tree(p + 2 + (ps << 3), 3); if (!bit(p + 1)) return 8 + tree(p + 130 + (ps << 3), 3); return 16 + tree(p + 258, 8); }

/* src: 13-byte LZMA-alone header + stream. 0 = exactly ulen bytes came out. */
int lzma_dec(const u8 *src, u32 slen, u8 *dst, u32 ulen)
{
	enum { IsMatch = 0, IsRep = 192, G0 = 204, G1 = 216, G2 = 228, Rep0L = 240, PosSlot = 432, Spec = 688, Align = 802, Len = 818, RepLen = 1332, Lit = 1846 };
	u32 lc, lp, pb, st = 0, r0 = 0, r1 = 0, r2 = 0, r3 = 0, o = 0;

	if (slen < 18 || src[0] >= 225 || src[13])
		return -1;
	lc = src[0] % 9; lp = src[0] / 9 % 5; pb = src[0] / 45;
	if (lc + lp > LCLP_MAX || (u32)(src[5] | src[6] << 8 | src[7] << 16 | (u32)src[8] << 24) != ulen)
		return -1;
	for (u32 i = 0; i < sizeof pr / 2; i++) pr[i] = 1024;
	rng = ~0u; code = (u32)src[14] << 24 | src[15] << 16 | src[16] << 8 | src[17];
	in = src + 18; inend = src + slen; over = 0;
	while (o < ulen && !over) {
		u32 ps = o & ((1u << pb) - 1), n;
		if (!bit(pr + IsMatch + (st << 4) + ps)) {
			u16 *p = pr + Lit + 768 * (((o & ((1u << lp) - 1)) << lc) + ((o ? dst[o - 1] : 0) >> (8 - lc)));
			u32 s = 1;
			if (st >= 7) {
				u32 m = dst[o - r0 - 1];
				do { u32 mb = m >> 7 & 1, b = bit(p + ((1 + mb) << 8) + s); m <<= 1; s = s << 1 | b; if (mb != b) break; } while (s < 256);
			}
			while (s < 256) s = s << 1 | bit(p + s);
			dst[o++] = s;
			st = st < 4 ? 0 : st < 10 ? st - 3 : st - 6;
			continue;
		}
		if (bit(pr + IsRep + st)) {
			if (!o) return -2;
			if (!bit(pr + G0 + st)) {
				if (!bit(pr + Rep0L + (st << 4) + ps)) { st = st < 7 ? 9 : 11; if (r0 >= o) return -2; dst[o] = dst[o - r0 - 1]; o++; continue; }
			} else {
				u32 d;
				if (!bit(pr + G1 + st)) d = r1; else { if (!bit(pr + G2 + st)) d = r2; else { d = r3; r3 = r2; } r2 = r1; }
				r1 = r0; r0 = d;
			}
			n = lenx(pr + RepLen, ps);
			st = st < 7 ? 8 : 11;
		} else {
			r3 = r2; r2 = r1; r1 = r0;
			n = lenx(pr + Len, ps);
			st = st < 7 ? 7 : 10;
			u32 sl = tree(pr + PosSlot + ((n > 3 ? 3 : n) << 6), 6);
			if (sl < 4) r0 = sl;
			else {
				int k = (sl >> 1) - 1;
				r0 = (2 | (sl & 1)) << k;
				if (sl < 14) r0 += rtree(pr + Spec + r0 - sl - 1 + 1, k);
				else {
					u32 v = 0;
					for (k -= 4; k--;) { norm(); rng >>= 1; u32 t = code >= rng; if (t) code -= rng; v = v << 1 | t; }
					r0 += (v << 4) + rtree(pr + Align, 4);
				}
			}
		}
		n += 2;
		if (r0 >= o || n > ulen - o) return -2;
		while (n--) { dst[o] = dst[o - r0 - 1]; o++; }
	}
	return over ? -3 : 0;
}
