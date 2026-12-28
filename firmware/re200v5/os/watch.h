/* SPDX-License-Identifier: GPL-2.0-or-later */
/* What is remembered about clients beyond their place in sta[]: name and addresses, totals over all their visits, and how each attempt to
 * connect went, for the controller's connection events. After udeco's staevents.go, staconn.go and stasnoop.go. */
#pragma once
#include <stdint.h>
#include "ap.h"
struct sb;
/* one attempt to connect. Times in ms, 0 = did not happen */
struct att { uint32_t start, auth, assoc, open, ip, data, soft, held, seq; uint16_t dnsq, dnsr, wpa_bad, assoc_bad, naks; uint8_t on, b, how, arpq, arpr, dot, sae; int8_t rssi; };         /* how: it came to its address, 1 DHCP, 2 without */
#define NIP6 4
struct client { uint8_t mac[6], here, ip[4], gw[4], ip6[NIP6][16], nip6; int16_t vid; uint32_t at; char name[33], dev[16];
	uint64_t rxb, txb; uint32_t rxp, txp, retries, fail;   /* earlier visits */
	struct att a; struct { uint32_t id, at; } dns[12]; };                   /* questions without answer yet */
const struct client *w_client(const uint8_t *mac);      /* never 0; all zero = nothing known */
void w_ip6(const uint8_t a[16], char o[40]);
/* from ap.c */
void w_try(const uint8_t *mac, int b, int rssi);        /* begins to authenticate; rssi 0 = not known */
void w_auth(const uint8_t *mac, int b, int rssi);       /* has */
void w_assoc(const struct sta *s);
void w_bad(const uint8_t *mac, int b, int join);        /* join: refused; else the password check failed */
void w_open(const struct sta *s);
void w_left(const struct sta *s, uint32_t when);
void w_in(const struct sta *s, const uint8_t *e, uint32_t n);
void w_out(const uint8_t *e, uint32_t n, int vid);
void w_tick(void);
void w_renamed(void);
/* events for the controller, one with each extra report */
int w_waiting(void);
void w_forget(void);                                    /* nobody wants them */
void w_note(struct sb *s, long long up, long long epoch_ms);         /* the oldest one as notif_payload; up: our running time as reported, seconds */
void w_noted(int ok);                                   /* 1 = the controller has it */
const char *wlan_net(int b);                            /* wlan.c: the controller's name for a network */
/* Is this one of the few packets that tell something (ARP, DHCP, DNS, IPv6 neighbours)? Asked for every packet, so only a look at a few bytes. */
static inline int w_want(const uint8_t *e, uint32_t n)
{
	int et = e[12] << 8 | e[13]; const uint8_t *p; int proto; if (n < 42) return 0;
	if (et == 0x806) return 1;
	if (et == 0x800) { if (e[14] != 0x45) return e[14] >> 4 == 4; proto = e[23]; p = e + 34; } else if (et == 0x86dd && n >= 62) { proto = e[20]; p = e + 54; if (proto == 58) return p[0] >= 133 && p[0] <= 136; } else return 0;
	if (proto == 6) return n >= (uint32_t)(p - e) + 20 && p[13] & 2 && ((p[0] == 3 && p[1] == 0x55) || (p[2] == 3 && p[3] == 0x55));
	return proto == 17 && ((!p[0] && (p[1] == 53 || p[1] == 67 || p[1] == 68)) || (!p[2] && (p[3] == 53 || p[3] == 67 || p[3] == 68)));
}
