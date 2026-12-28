/* SPDX-License-Identifier: GPL-2.0-or-later */
/* An SSH server that knows one command. UniFi Network adopts a device by logging in as "ubnt" and running
 *   /usr/bin/syswrapper.sh set-adopt <inform address> <key>
 * Only the controller's address gets in, and only while nobody has adopted this device. There is no shell: any other command does nothing.
 * One connection; ecdh-sha2-nistp256, rsa-sha2-256 (the controller takes RSA host keys only), aes128-ctr, hmac-sha2-256. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "ssh.h"
#include "sae.h"
#include "net.h"
#include "../agent/proto.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
#include "sshkey.inc"                   /* made by scripts/sshkey.py: RN[64], RD[64], RR[64] = 2^4096 mod n, RI = -1/n mod 2^32; e = 65537 */

/* ---- RSA, 2048 bits. No branch and no address depends on the key ---- */
static void mm(u32 *r, const u32 *a, const u32 *b)      /* a * b / 2^2048 mod n */
{
	static u32 t[66]; memset(t, 0, sizeof t);
	for (int i = 0; i < 64; i++) {
		u64 c = 0; for (int j = 0; j < 64; j++) { c += (u64)a[j] * b[i] + t[j]; t[j] = c; c >>= 32; } c += t[64]; t[64] = c; t[65] = c >> 32;
		u32 m = t[0] * RI; c = ((u64)m * RN[0] + t[0]) >> 32; for (int j = 1; j < 64; j++) { c += (u64)m * RN[j] + t[j]; t[j - 1] = c; c >>= 32; } c += t[64]; t[63] = c; t[64] = t[65] + (c >> 32);
	}
	static u32 u[64]; u32 b0 = 0; for (int i = 0; i < 64; i++) { u64 v = (u64)t[i] - RN[i] - b0; u[i] = v; b0 = v >> 63; }
	b0 = -(b0 & (t[64] ^ 1)); for (int i = 0; i < 64; i++) r[i] = u[i] ^ ((u[i] ^ t[i]) & b0);
}
static void rsa_sign(const u8 hash[32], u8 sig[256])
{
	static const u8 di[19] = { 0x30, 0x31, 0x30, 0x0d, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1, 5, 0, 4, 0x20 }; static u32 x[64], r[64], s[64], one[64]; u8 m[256];
	memset(m, 255, sizeof m); m[0] = 0; m[1] = 1; m[204] = 0; memcpy(m + 205, di, 19); memcpy(m + 224, hash, 32);
	for (int i = 0; i < 64; i++) x[63 - i] = (u32)m[4 * i] << 24 | m[4 * i + 1] << 16 | m[4 * i + 2] << 8 | m[4 * i + 3];
	memset(one, 0, sizeof one); one[0] = 1; mm(x, x, RR); mm(r, one, RR);
	for (int i = 2048; i--;) { u32 k = -(RD[i / 32] >> i % 32 & 1); mm(r, r, r); mm(s, r, x); for (int j = 0; j < 64; j++) r[j] ^= (r[j] ^ s[j]) & k; }
	mm(r, r, one); for (int i = 0; i < 256; i++) sig[255 - i] = r[i / 4] >> 8 * (i & 3);
	memset(x, 0, sizeof x); memset(s, 0, sizeof s);
}

/* ---- messages ---- */
enum { IDENT, KEXINIT, KEXDH, NEWKEYS, SERVICE, AUTH, OPEN };
static struct {
	int st, skip, tries, shell, late, enc_in, enc_out, sid_set, chan, closed; u32 peer, id, sq_in, sq_out, need; struct sha256 h; u8 sid[32], hh[32], ki[176], ko[176], ci[16], co[16], mi[32], mo[32], k[6][32]; char line[400]; u32 ln;
} S;
static const char VERS[] = "SSH-2.0-dropbear_2019.78";
static const char KEX[] = "ecdh-sha2-nistp256", HKEY[] = "rsa-sha2-256", CIPH[] = "aes128-ctr", MACA[] = "hmac-sha2-256";
static u32 g32(const u8 *p) { return (u32)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void p32(u8 *p, u32 v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
struct w { u8 b[900]; u32 n; };
static void w1(struct w *w, int v) { if (w->n < sizeof w->b) w->b[w->n++] = v; }
static void w4(struct w *w, u32 v) { w1(w, v >> 24); w1(w, v >> 16); w1(w, v >> 8); w1(w, v); }
static void wb(struct w *w, const void *p, u32 n) { if (n <= sizeof w->b - w->n) { memcpy(w->b + w->n, p, n); w->n += n; } }
static void ws(struct w *w, const void *p, u32 n) { w4(w, n); wb(w, p, n); }
static void wt(struct w *w, const char *s) { ws(w, s, strlen(s)); }
struct r { const u8 *p; u32 n; int bad; };
static u32 r1(struct r *r) { if (!r->n) { r->bad = 1; return 0; } r->n--; return *r->p++; }
static u32 r4(struct r *r) { if (r->n < 4) { r->bad = 1; r->n = 0; return 0; } u32 v = g32(r->p); r->p += 4; r->n -= 4; return v; }
static const u8 *rs(struct r *r, u32 *n) { *n = r4(r); if (r->bad || *n > r->n) { r->bad = 1; *n = 0; return (const u8 *)""; } const u8 *p = r->p; r->p += *n; r->n -= *n; return p; }
static int is(const u8 *p, u32 n, const char *s) { return n == strlen(s) && !memcmp(p, s, n); }
static void ctr(const u8 *w, u8 c[16], u8 *d, u32 n) { u8 x[16]; for (; n >= 16; n -= 16, d += 16) { aes_enc(w, c, x); for (int i = 0; i < 16; i++) d[i] ^= x[i]; for (int i = 15; i >= 0 && !++c[i]; i--) ; } }
static void hs(struct sha256 *h, const void *p, u32 n) { u8 l[4]; p32(l, n); sha256_add(h, l, 4); sha256_add(h, p, n); }
static void put(struct ssh_out *o, const struct w *w)
{
	u32 bl = S.enc_out ? 16 : 8, pad = bl - (5 + w->n) % bl, n = 5 + w->n; if (pad < 4) pad += bl; u8 *b = o->b + o->n, q[4];
	if (n + pad + 32 > sizeof o->b - o->n) { o->end = 1; return; }
	p32(b, 1 + w->n + pad); b[4] = pad; memcpy(b + 5, w->b, w->n); for (u32 i = 0; i < pad; i++) b[n + i] = rnd32(); n += pad;
	if (S.enc_out) { p32(q, S.sq_out); hmac_sha256(S.mo, 32, (struct seg[]){ { q, 4 }, { b, n } }, 2, b + n); ctr(S.ko, S.co, b, n); n += 32; }
	S.sq_out++; o->n += n;
}
static void quit(struct ssh_out *o, const char *why) { logf_("ssh: %s", why); struct w w = { .n = 0 }; w1(&w, 1); w4(&w, 2); wt(&w, "closed"); w4(&w, 0); put(o, &w); o->end = 1; }
void ssh_open(struct ssh_out *o)
{
	memset(&S, 0, sizeof S); o->n = 0; o->end = 0; memcpy(o->b, VERS, sizeof VERS - 1); memcpy(o->b + sizeof VERS - 1, "\r\n", 2); o->n = sizeof VERS + 1;
}
static void hello(struct ssh_out *o)
{
	struct w w = { .n = 0 }; w1(&w, 20); for (int i = 0; i < 4; i++) w4(&w, rnd32());
	wt(&w, KEX); wt(&w, HKEY); wt(&w, CIPH); wt(&w, CIPH); wt(&w, MACA); wt(&w, MACA); wt(&w, "none"); wt(&w, "none"); w4(&w, 0); w4(&w, 0); w1(&w, 0); w4(&w, 0);
	put(o, &w); memcpy(S.line, w.b, S.ln = w.n);            /* part of what gets signed, needed once the other side's is there */
}
static int in_list(const u8 *l, u32 n, const char *x, int *first)
{
	u32 k = strlen(x), i = 0, at = 0; for (;; i = at + 1) { for (at = i; at < n && l[at] != ','; at++) ; if (at - i == k && !memcmp(l + i, x, k)) { if (first) *first = !i; return 1; } if (at >= n) return 0; }
}
static int kexinit(struct ssh_out *o, const u8 *p, u32 n)
{
	static const char *const want[] = { KEX, HKEY, CIPH, CIPH, MACA, MACA, "none", "none" }; struct r r = { p + 17, n - 17, 0 }; int f[2] = { 0, 0 }; if (n < 17) return -1;
	for (int i = 0; i < 8; i++) {
		u32 l; const u8 *s = rs(&r, &l); if (r.bad) return -1;
		if (!in_list(s, l, want[i], i < 2 ? &f[i] : 0)) { logf_("ssh: the controller does not know %s, only %.*s", want[i], (int)(l < 300 ? l : 300), (const char *)s); quit(o, "no common method"); return 1; }
	}
	u32 l; rs(&r, &l); rs(&r, &l); S.skip = r1(&r) && !(f[0] && f[1]); if (r.bad) return -1;
	hs(&S.h, p, n); hs(&S.h, S.line, S.ln); S.ln = 0; S.st = KEXDH; return 0;
}
static void hostkey(struct w *w) { u8 n[257]; n[0] = 0; for (int i = 0; i < 256; i++) n[256 - i] = RN[i / 4] >> 8 * (i & 3); wt(w, "ssh-rsa"); ws(w, "\1\0\1", 3); ws(w, n, 257); }
static int kexdh(struct ssh_out *o, const u8 *p, u32 n)
{
	struct r r = { p + 1, n - 1, 0 }; u32 l; const u8 *q = rs(&r, &l); u8 pub[65], z[32], k[37], sig[256]; static struct w a, b; if (p[0] != 30 || r.bad || l != 65 || q[0] != 4) return -1;
	pub[0] = 4; if (p256_dh(q + 1, pub + 1, z)) return -1;
	a.n = 0; hostkey(&a); hs(&S.h, a.b, a.n); hs(&S.h, q, 65); hs(&S.h, pub, 65);
	u32 i = 0, kn; while (i < 31 && !z[i]) i++; kn = 32 - i + (z[i] >> 7); p32(k, kn); k[4] = 0; memcpy(k + 4 + (z[i] >> 7), z + i, 32 - i); kn += 4;    /* the secret as a number */
	sha256_add(&S.h, k, kn); sha256_end(&S.h, S.hh); memcpy(S.sid, S.hh, 32);
	for (int c = 0; c < 6; c++) { struct sha256 x; u8 ch = 'A' + c; sha256_init(&x); sha256_add(&x, k, kn); sha256_add(&x, S.hh, 32); sha256_add(&x, &ch, 1); sha256_add(&x, S.sid, 32); sha256_end(&x, S.k[c]); }
	memset(z, 0, 32); memset(k, 0, sizeof k);
	struct sha256 x; u8 d[32]; sha256_init(&x); sha256_add(&x, S.hh, 32); sha256_end(&x, d); rsa_sign(d, sig);
	b.n = 0; w1(&b, 31); ws(&b, a.b, a.n); ws(&b, pub, 65); a.n = 0; wt(&a, HKEY); ws(&a, sig, 256); ws(&b, a.b, a.n); put(o, &b);
	b.n = 0; w1(&b, 21); put(o, &b); aes_key(S.k[3], S.ko); memcpy(S.co, S.k[1], 16); memcpy(S.mo, S.k[5], 32); S.enc_out = 1; S.st = NEWKEYS; return 0;
}
/* .. set-adopt <address> <32 hex digits> .. */
static int command(char *s)
{
	char *save = 0, *w = strtok_r(s, " \t\r\n'\"", &save); while (w && strcmp(w, "set-adopt")) w = strtok_r(0, " \t\r\n'\"", &save);
	char *u = w ? strtok_r(0, " \t\r\n'\"", &save) : 0, *k = u ? strtok_r(0, " \t\r\n'\";", &save) : 0; if (!k || strlen(k) != 32) return 0;
	for (int i = 0; i < 32; i++) if (!isxdigit((u8)k[i])) return 0;
	logf_("ssh: the controller adopts this device"); app_set_adopt(u, k); return 1;
}
static void one(struct ssh_out *o, int t) { struct w w = { .n = 0 }; w1(&w, t); w4(&w, S.peer); put(o, &w); }
static void done(struct ssh_out *o) { struct w w = { .n = 0 }; w1(&w, 98); w4(&w, S.peer); wt(&w, "exit-status"); w1(&w, 0); w4(&w, 0); put(o, &w); one(o, 96); one(o, 97); S.closed = 1; }
void ssh_late(struct ssh_out *o) { if (S.late && !o->n && !o->end) { S.late = 0; if (!S.closed) done(o); } }      /* some clients lose their way when the end comes together with the "yes" to their command */
static int message(struct ssh_out *o, const u8 *p, u32 n)       /* -1: not what it should be */
{
	struct w w = { .n = 0 }; struct r r = { p + 1, n - 1, 0 }; u32 l; const u8 *s; int t = p[0], want;
	if (t == 1) { o->end = 1; return 0; } if ((t >= 2 && t <= 4) || (t == 7 && S.enc_in)) return 0;
	if (S.skip && S.st == KEXDH) { S.skip = 0; return 0; }          /* guessed another method */
	switch (S.st) {
	case KEXINIT: return t == 20 ? kexinit(o, p, n) < 0 ? -1 : 0 : -1;
	case KEXDH: return kexdh(o, p, n);
	case NEWKEYS: if (t != 21) return -1; aes_key(S.k[2], S.ki); memcpy(S.ci, S.k[0], 16); memcpy(S.mi, S.k[4], 32); memset(S.k, 0, sizeof S.k); S.enc_in = 1; S.st = SERVICE; return 0;
	case SERVICE: case AUTH: if (S.st == AUTH && t == 50) break; s = rs(&r, &l); if (t != 5 || !is(s, l, "ssh-userauth")) return -1; w1(&w, 6); wt(&w, "ssh-userauth"); put(o, &w); S.st = AUTH; return 0;
	}
	if (S.st == AUTH) {     /* some ask for the service again before every try */
		rs(&r, &l); rs(&r, &l); s = rs(&r, &l); if (r.bad) return -1;
		if (is(s, l, "password")) { w1(&w, 52); S.st = OPEN; } else { if (++S.tries > 10) return -1; w1(&w, 51); wt(&w, "password"); w1(&w, 0); }        /* any password: before the adoption both sides know none */
		put(o, &w); return 0;
	}
	if (t >= 93 && t <= 100 && r4(&r) != S.id) return r.bad ? -1 : 0;       /* late news about a channel that is gone */
	switch (t) {
	case 80: rs(&r, &l); if (r1(&r)) { w1(&w, 82); put(o, &w); } return 0;
	case 90: s = rs(&r, &l); { u32 c = r4(&r); int ok = is(s, l, "session") && (!S.chan || S.closed); if (r.bad) return -1;
		if (ok) { S.chan = 1; S.closed = S.shell = S.late = 0; S.ln = 0; S.peer = c; S.id++; w1(&w, 91); w4(&w, c); w4(&w, S.id); w4(&w, 65536); w4(&w, 2048); } else { w1(&w, 92); w4(&w, c); w4(&w, 1); wt(&w, "no"); w4(&w, 0); } put(o, &w); } return 0;
	case 98: s = rs(&r, &l); want = r1(&r); if (r.bad || !S.chan) return -1;
		{ int ex = is(s, l, "exec"), sh = is(s, l, "shell"), ok = ex || sh || is(s, l, "env") || is(s, l, "pty-req"); if (S.closed) return 0; if (want) one(o, ok ? 99 : 100);
		if (ex) { u32 k; const u8 *c = rs(&r, &k); if (r.bad) return -1; if (k > sizeof S.line - 1) k = sizeof S.line - 1; memcpy(S.line, c, k); S.line[k] = 0; if (!command(S.line)) logf_("ssh: another command, nothing done"); S.late = 1; }
		if (sh) S.shell = 1; } return 0;
	case 94: s = rs(&r, &l); if (r.bad) return -1; if (!S.shell || S.closed) return 0;
		for (u32 i = 0; i < l; i++) { if (s[i] != '\n' && s[i] != '\r') { if (S.ln < sizeof S.line - 1) S.line[S.ln++] = s[i]; continue; } S.line[S.ln] = 0; S.ln = 0; int e = !strcmp(S.line, "exit"); if (command(S.line) || e) { done(o); return 0; } } return 0;
	case 93: case 99: case 100: case 95: return 0;
	case 96: if (S.shell && !S.closed) done(o); return 0;
	case 97: if (!S.closed && S.chan) one(o, 97); S.closed = 1; return 0;
	case 20: quit(o, "new keys are not made during a connection"); return 0;
	}
	w1(&w, 3); w4(&w, S.sq_in - 1); put(o, &w); return 0;
}
u32 ssh_eat(struct ssh_out *o, u8 *in, u32 n)
{
	u32 at = 0;
	while (!o->end && sizeof o->b - o->n > 1400) {          /* room for the longest answer */
		u8 *b = in + at; u32 m = n - at, l;
		if (S.st == IDENT) {
			u8 *e = memchr(b, '\n', m); if (!e) { if (m > 255) quit(o, "no SSH client"); break; } u32 k = e - b; at += k + 1; if (k && b[k - 1] == '\r') k--;
			if (k < 8 || memcmp(b, "SSH-2.0-", 8)) { quit(o, "no SSH 2 client"); break; }
			logf_("ssh: login by %.*s", (int)(k < 60 ? k : 60), (char *)b); sha256_init(&S.h); hs(&S.h, b, k); hs(&S.h, VERS, sizeof VERS - 1); S.st = KEXINIT; hello(o); continue;
		}
		u32 bl = S.enc_in ? 16 : 8, mac = S.enc_in ? 32 : 0; if (m < bl) break;
		if (S.enc_in && !S.need) ctr(S.ki, S.ci, b, 16);
		l = g32(b); if (l < 5 || l > 3500 || (l + 4) % bl) { quit(o, "broken packet"); break; }
		S.need = 1; if (m < 4 + l + mac) break;
		if (S.enc_in) { u8 q[4], v[32]; ctr(S.ki, S.ci, b + 16, l + 4 - 16); p32(q, S.sq_in); hmac_sha256(S.mi, 32, (struct seg[]){ { q, 4 }, { b, l + 4 } }, 2, v); int x = 0; for (int i = 0; i < 32; i++) x |= v[i] ^ b[l + 4 + i]; if (x) { quit(o, "wrong check value"); break; } }
		S.need = 0; S.sq_in++; at += 4 + l + mac; if (b[4] + 2u > l) { quit(o, "broken packet"); break; }
		if (message(o, b + 5, l - 1 - b[4]) < 0) quit(o, "unexpected message");
	}
	return at;
}

/* ---- TCP: one connection. Taken in by the receiver, worked on by the timer: signing takes half a second ---- */
static struct { int st, tries, fin; u8 mac[6], ip[4]; u16 rp; u32 rcv, una, nxt, end, at, rto, born, mss, wnd, got; u8 in[4096]; } T;       /* st 1: SYN answered, 2: open. una..end: to be sent, una is at O.b[0] */
static struct ssh_out O;
static u16 t16(const u8 *p) { return p[0] << 8 | p[1]; }
static void out(int fl, u32 sq, const u8 *d, u32 n) { net_seg(fl, T.mac, T.ip, 22, T.rp, sq, T.rcv, sizeof T.in - T.got, d, n); }
static void push(void)
{
	while (T.nxt - T.una < O.n) { u32 a = T.nxt - T.una, n = O.n - a; if (n > T.mss) n = T.mss; if (a + n > T.wnd) break; if (!a) T.at = now_ms(); out(24, T.nxt, O.b + a, n); T.nxt += n; }
	if (O.end && T.nxt - T.una == O.n && !T.fin) { T.fin = 1; if (!O.n) T.at = now_ms(); out(17, T.nxt, 0, 0); T.nxt++; }
}
void ssh_in(const u8 *mac, const u8 *ip, const u8 *t, const u8 *d, u32 n)
{
	int fl = t[13]; u32 sq = g32(t + 4), ak = g32(t + 8); int mine = T.st && T.rp == t16(t) && !memcmp(T.ip, ip, 4);
	if (fl & 4) { if (mine && sq == T.rcv) T.st = 0; return; }
	if (fl & 2) {
		if (fl & 16 || (mine && T.st == 2) || (T.st && !mine && now_ms() - T.born < 30000 && !O.end)) return;
		if (!app_ssh_from(ip)) { net_seg(20, mac, ip, 22, t16(t), 0, sq + 1, 0, 0, 0); return; }
		memset(&T, 0, sizeof T); memcpy(T.mac, mac, 6); memcpy(T.ip, ip, 4); T.rp = t16(t); T.rcv = sq + 1; T.una = rnd32(); T.st = 1; T.at = T.born = now_ms(); T.rto = 500; T.wnd = t16(t + 14); T.mss = 536;
		for (u32 h = (t[12] >> 4) * 4, o = 20; o + 4 <= h && t[o];) { if (t[o] == 1) { o++; continue; } if (t[o] == 2) { u32 v = t16(t + o + 2); T.mss = v > 1460 ? 1460 : v < 200 ? 200 : v; } if (t[o + 1] < 2) break; o += t[o + 1]; }
		O.n = O.end = 0; out(18, T.una, 0, 0); T.nxt = ++T.una; return;
	}
	if (!mine) { net_seg(20, mac, ip, 22, t16(t), fl & 16 ? ak : 0, sq + n + (fl & 1), 0, 0, 0); return; }
	if (!(fl & 16) || ak - T.una > T.nxt - T.una) return;
	T.wnd = t16(t + 14); if (T.st == 1) { T.st = 2; ssh_open(&O); }
	u32 k = ak - T.una; if (k) { if (k > O.n) { T.st = 0; return; } memmove(O.b, O.b + k, O.n - k); O.n -= k; T.una = ak; T.at = now_ms(); T.tries = 0; T.rto = 500; }       /* k > O.n: our goodbye has arrived */
	if (!n && !(fl & 1)) return;
	u32 skip = T.rcv - sq; if (skip <= n) { d += skip; n -= skip; if (n <= sizeof T.in - T.got) { memcpy(T.in + T.got, d, n); T.got += n; T.rcv += n; if (fl & 1) { T.rcv++; O.end = 1; } } }
	out(16, T.nxt, 0, 0);
}
void ssh_tick(void)
{
	u32 now = now_ms(); if (!T.st) return;
	if (now - T.born > 120000) { T.st = 0; return; }
	if (T.st == 2 && T.got) { u32 k = ssh_eat(&O, T.in, T.got); if (k) { memmove(T.in, T.in + k, T.got - k); T.got -= k; } }
	if (T.st == 2) { ssh_late(&O); push(); }
	now = now_ms(); if ((T.st == 1 || T.nxt != T.una) && now - T.at > T.rto) {
		if (++T.tries > 6) { T.st = 0; return; } T.at = now; T.rto *= 2; if (T.st == 1) { out(18, T.una - 1, 0, 0); return; } T.nxt = T.una; T.fin = 0; push();
	}
}
