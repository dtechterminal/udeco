/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "core.h"
#include <string.h>

u32 crc32(u32 crc, const void *p, u32 len)
{
	const u8 *b = p;
	crc = ~crc;
	while (len--) {
		crc ^= *b++;
		for (int i = 0; i < 8; i++)
			crc = (crc >> 1) ^ (0xedb88320u & -(crc & 1));
	}
	return ~crc;
}

/* The only two ways to change the flash: both refuse everything outside STATE and SLOT. */
static int writable(u32 off, u32 len)
{
	if (off >= STATE_OFF && off < STATE_OFF + SECTOR)
		return len <= STATE_OFF + SECTOR - off;
	return off >= SLOT_OFF && off < SLOT_END && len <= SLOT_END - off;
}
static int f_erase(u32 off)
{
	return (off & (SECTOR - 1)) || !writable(off, SECTOR) ? -1 : flash_erase_raw(off);
}
static int f_prog(u32 off, const void *b, u32 len)
{
	return writable(off, len) ? flash_prog_raw(off, b, len) : -1;
}

const char *img_check_hdr(const struct img_hdr *h)
{
	if (h->magic != IMG_MAGIC)
		return "not a udeco RE200 v5 image";
	if (h->hdr_crc != crc32(0, h, HDR_SIZE - 4))
		return "header damaged";
	if (memcmp(h->board, IMG_BOARD, sizeof IMG_BOARD))
		return "image is for another device";
	if (h->len < 16 || h->len > SLOT_SIZE - HDR_SIZE)
		return "image does not fit the flash";
	if (h->kind == KIND_STOCK) {
		if (h->load != STOCK_LOAD || h->entry != STOCK_LOAD || (h->koff & 3) || h->koff > h->len || h->klen < 18 ||
		    h->klen > h->len - h->koff || h->ulen < 16 || h->ulen > STOCK_MAX)
			return "bad stock image";
		return NULL;
	}
	if (h->kind != KIND_LINUX)
		return "unknown image type";
	if (h->load < LOAD_MIN || h->load >= LOAD_MAX || (h->load & 3) || h->len > LOAD_MAX - h->load)
		return "bad load address";
	if (h->entry < h->load || h->entry - h->load >= h->len || (h->entry & 3))
		return "bad entry address";
	return NULL;
}

const char *img_check(const u8 *img, u32 len)
{
	struct img_hdr h;
	const char *e;

	if (len < HDR_SIZE)
		return "file too short";
	memcpy(&h, img, HDR_SIZE);
	if ((e = img_check_hdr(&h)))
		return e;
	if (len - HDR_SIZE != h.len)
		return "file is not complete";
	if (crc32(0, img + HDR_SIZE, h.len) != h.data_crc)
		return "image damaged";
	return NULL;
}

/* The header goes in last, so a write that is cut short never looks bootable. */
int slot_write(const u8 *img, u32 len)
{
	u8 b[256];

	if (img_check(img, len))
		return -1;
	for (u32 o = 0; o < len; o += SECTOR)
		if (f_erase(SLOT_OFF + o))
			return -2;
	for (u32 o = HDR_SIZE, n; o < len; o += n) {
		n = 256 - (o & 255);
		if (n > len - o)
			n = len - o;
		if (f_prog(SLOT_OFF + o, img + o, n) || flash_read(SLOT_OFF + o, b, n) || memcmp(b, img + o, n))
			return -3;
	}
	if (f_prog(SLOT_OFF, img, HDR_SIZE) || flash_read(SLOT_OFF, b, HDR_SIZE) || memcmp(b, img, HDR_SIZE))
		return -4;
	return 0;
}

int slot_load(u8 *dst, u32 max, struct img_hdr *h)
{
	if (flash_read(SLOT_OFF, h, HDR_SIZE) || img_check_hdr(h) || h->len > max)
		return -1;
	if (flash_read(SLOT_OFF + HDR_SIZE, dst, h->len))
		return -1;
	return crc32(0, dst, h->len) == h->data_crc ? 0 : -1;
}

/* Boot log: one byte per event, appended without an erase. Linux appends ENTRY_OK
 * when it is healthy; failures are the ENTRY_TRYs since the last ENTRY_OK. */
static u32 log_scan(int *fails)
{
	u8 b[64];
	u32 used = 0;

	*fails = 0;
	for (u32 o = 0; o < SECTOR; o += sizeof b) {
		if (flash_read(STATE_OFF + o, b, sizeof b))
			return SECTOR;
		for (u32 i = 0; i < sizeof b; i++) {
			if (b[i] == 0xff)
				continue;
			used = o + i + 1;
			if (b[i] == ENTRY_TRY)
				++*fails;
			else if (b[i] == ENTRY_OK)
				*fails = 0;
		}
	}
	return used;
}
int boot_fails(void)
{
	int f;
	log_scan(&f);
	return f;
}
int boot_note(u8 what)
{
	int f;
	u32 at = log_scan(&f);

	if (at >= SECTOR) {
		u8 t = ENTRY_TRY;
		if (f_erase(STATE_OFF))
			return -1;
		if (f > MAX_FAILS)
			f = MAX_FAILS;
		for (at = 0; at < (u32)f; at++)
			if (f_prog(STATE_OFF + at, &t, 1))
				return -1;
	}
	return f_prog(STATE_OFF + at, &what, 1);
}

/* Swap TP-Link's header. The loader's first bytes share its 4 KB sector, so this is the one write that must not be
 * interrupted (well under a second); it is skipped when the right header is already there. */
static int hdr_set(u32 from)
{
	static u8 s[SECTOR], b[SECTOR];

	if (flash_read(LOADER_OFF, s, SECTOR) || flash_read(from, b, TPHDR) || memcmp(b, "IMG0", 4) || memcmp(s, "IMG0", 4))
		return -1;
	if (!memcmp(s, b, TPHDR))
		return 0;
	memcpy(s, b, TPHDR);
	for (int i = 0; i < 8; i++)
		if (!flash_erase_raw(LOADER_OFF) && !flash_prog_raw(LOADER_OFF, s, SECTOR) && !flash_read(LOADER_OFF, b, SECTOR) && !memcmp(s, b, SECTOR))
			return 0;
	return -2;
}
int install(const u8 *img, u32 len)
{
	struct img_hdr h;

	if (img_check(img, len))
		return -1;
	memcpy(&h, img, HDR_SIZE);
	if (hdr_set(HDR_OURS))                  /* from here on the slot's content does not matter to the header */
		return -2;
	if (slot_write(img, len))
		return -3;
	if (h.kind != KIND_STOCK)
		return boot_note(ENTRY_OK) ? -4 : 0;
	return f_erase(STATE_OFF) ? -4 : hdr_set(HDR_STOCK);    /* flash is now what the stock header describes */
}

/* ---- ARP, ping and a TFTP server that takes one upload ---- */
#ifndef IP0
#define IP0 192
#define IP1 168
#define IP2 0
#define IP3 254
#endif                                  /* the stock firmware's own address */
static u8 my_ip[4] = { IP0, IP1, IP2, IP3 };
/* also one in the range computers give themselves when nothing hands out addresses; answers use whichever was asked for */
static int for_me(const u8 *d)
{
	static const u8 a[2][4] = { { IP0, IP1, IP2, IP3 }, { 169, 254, 55, 90 } };
	for (int i = 0; i < 2; i++)
		if (!memcmp(d, a[i], 4)) { memcpy(my_ip, a[i], 4); return 1; }
	return 0;
}
u8 my_mac[6] = { 0x02, 0x52, 0x45, 0x20, 0x05, 0x01 };
int net_ready;
u32 net_last;

static u8 *rx;
static u32 rxcap, rxlen, lastsend;
static int active;
static u16 block, peer_port;
static u8 peer_ip[4], peer_mac[6];
static u8 out[600];
#define MY_TID 2069

static u16 g16(const u8 *p) { return p[0] << 8 | p[1]; }
static void p16(u8 *p, u16 v) { p[0] = v >> 8; p[1] = v; }
static u16 csum(const u8 *p, u32 n, u32 s)
{
	for (; n > 1; p += 2, n -= 2)
		s += g16(p);
	if (n)
		s += p[0] << 8;
	while (s >> 16)
		s = (s & 0xffff) + (s >> 16);
	return ~s;
}
static void ip_out(const u8 *mac, const u8 *ip, u8 proto, u32 plen)
{
	u8 *i = out + 14;
	memcpy(out, mac, 6); memcpy(out + 6, my_mac, 6); p16(out + 12, 0x800);
	memset(i, 0, 20);
	i[0] = 0x45; p16(i + 2, 20 + plen); i[8] = 64; i[9] = proto;
	memcpy(i + 12, my_ip, 4); memcpy(i + 16, ip, 4);
	p16(i + 10, csum(i, 20, 0));
	u32 n = 34 + plen;
	while (n < 60)
		out[n++] = 0;
	eth_send(out, n);
}
static void udp_out(const u8 *mac, const u8 *ip, u16 port, u32 n)
{
	u8 *u = out + 34;
	p16(u, MY_TID); p16(u + 2, port); p16(u + 4, 8 + n); p16(u + 6, 0);
	ip_out(mac, ip, 17, 8 + n);
}
static void ack(void)
{
	p16(out + 42, 4); p16(out + 44, block);
	lastsend = now_ms();
	udp_out(peer_mac, peer_ip, peer_port, 4);
}
static void tftp_err(const u8 *mac, const u8 *ip, u16 port, u16 code, const char *m)
{
	u32 n = strlen(m) + 1;
	p16(out + 42, 5); p16(out + 44, code); memcpy(out + 46, m, n);
	udp_out(mac, ip, port, 4 + n);
}
void net_init(u8 *buf, u32 cap) { rx = buf; rxcap = cap; active = 0; net_ready = 0; net_last = now_ms(); }

static int octet(const u8 *p, u32 n)
{
	u32 i = 0;
	while (i < n && p[i]) i++;
	if (++i + 6 > n)
		return 0;
	for (int k = 0; k < 5; k++)
		if ((p[i + k] | 0x20) != "octet"[k])
			return 0;
	return p[i + 5] == 0;
}

static void tftp(const u8 *mac, const u8 *ip, u16 sport, u16 dport, const u8 *p, u32 n)
{
	if (n < 4 || net_ready)
		return;
	u16 op = g16(p);
	int same = active && !memcmp(ip, peer_ip, 4) && sport == peer_port;

	if (dport == 69) {
		if (op == 1) { tftp_err(mac, ip, sport, 2, "upload only"); return; }
		if (op != 2) return;
		if (active && !same) { tftp_err(mac, ip, sport, 0, "busy with another upload"); return; }
		if (!octet(p + 2, n - 2)) { tftp_err(mac, ip, sport, 0, "use binary (octet) mode"); return; }
		memcpy(peer_ip, ip, 4); memcpy(peer_mac, mac, 6);
		peer_port = sport; block = 0; rxlen = 0; active = 1; net_last = now_ms();
		say("tftp: upload started\n");
		ack();
		return;
	}
	if (dport != MY_TID || !same)
		return;
	if (op == 5) { active = 0; return; }
	if (op != 3)
		return;
	u16 b = g16(p + 2);
	n -= 4;
	if (b == block) { ack(); return; }              /* our ACK was lost */
	if (b != (u16)(block + 1) || n > 512)
		return;
	if (n > rxcap - rxlen) { tftp_err(mac, ip, sport, 3, "image does not fit the flash"); active = 0; return; }
	memcpy(rx + rxlen, p + 4, n);
	rxlen += n;
	net_last = now_ms();
	if (n == 512) { block = b; ack(); return; }
	const char *e = img_check(rx, rxlen);
	active = 0;
	if (e) { say("tftp: rejected: "); say(e); say("\n"); tftp_err(mac, ip, sport, 0, e); return; }
	block = b;
	ack();
	net_ready = rxlen;
}

int net_busy(void) { return active || net_ready; }
void net_poll(void)
{
	if (!active)
		return;
	if (now_ms() - net_last > 20000) { active = 0; say("tftp: timed out\n"); }
	else if (now_ms() - lastsend > 1000) ack();
}

void net_input(const u8 *f, u32 len)
{
	if (len < 42)
		return;
	const u8 *smac = f + 6, *i = f + 14;
	int uni = !memcmp(f, my_mac, 6);

	if (g16(f + 12) == 0x806) {
		if (g16(i) != 1 || g16(i + 2) != 0x800 || g16(i + 6) != 1 || !for_me(i + 24))
			return;
		memset(out, 0, 60);
		memcpy(out, smac, 6); memcpy(out + 6, my_mac, 6); p16(out + 12, 0x806);
		memcpy(out + 14, "\0\1\x08\0\6\4\0\2", 8);
		memcpy(out + 22, my_mac, 6); memcpy(out + 28, my_ip, 4); memcpy(out + 32, i + 8, 10);
		eth_send(out, 60);
		return;
	}
	if (!uni || g16(f + 12) != 0x800 || i[0] != 0x45 || csum(i, 20, 0) || (g16(i + 6) & 0x3fff) || !for_me(i + 16))
		return;
	u32 tot = g16(i + 2);
	if (tot < 28 || tot > len - 14)
		return;
	const u8 *p = i + 20;
	u32 n = tot - 20;
	if (i[9] == 1 && p[0] == 8 && n <= sizeof out - 34) {
		memcpy(out + 34, p, n);
		out[34] = 0; p16(out + 36, 0); p16(out + 36, csum(out + 34, n, 0));
		ip_out(smac, i + 12, 1, n);
	} else if (i[9] == 17) {
		u32 ul = g16(p + 4);
		if (ul < 8 || ul > n)
			return;
		if (g16(p + 6) && csum(p, ul, 17 + ul + g16(i + 12) + g16(i + 14) + g16(i + 16) + g16(i + 18)))
			return;
		tftp(smac, i + 12, g16(p), g16(p + 2), p + 8, ul - 8);
	}
}
