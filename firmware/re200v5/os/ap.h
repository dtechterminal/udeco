/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 802.11 access point: joining, WPA2 and WPA3 (password, CCMP), protected management frames, power save, bridging. The radio driver and the wire are behind the calls at the end. */
#pragma once
#include <stdint.h>
#include "wifi2.h"
#include "sae.h"
#define NBSS 4                          /* networks on each radio */
#define NSTA 24                         /* clients of both radios together; the place in the table is the same number in either radio */
/* The radios: 0 = 2.4 GHz (wifi2.c), always there; 1 = 5 GHz (wifi5.c, hw5_hw.c), may be missing. Network numbers in here run through both: 0-3, 4-7,
 * then UP. A driver gets 0-3, and 4 for UP. */
#define NBAND 2
struct drv {
	int (*init)(const uint8_t *cal, int level);             /* cal: calibration sector or 0. level: how far to go, 5 GHz only (hw5_hw.h). 0 = runs */
	int (*channel)(int ch, int width);
	int (*tx)(int q, int wcid, const uint8_t *f, uint32_t n, uint32_t rate, uint32_t flags, const uint8_t *pn);
	uint8_t *(*room)(int q);                                /* where the next frame may be built, 0 = elsewhere */
	void (*ap)(const uint8_t *const *mac, int n, int tu);
	void (*client)(int w, const uint8_t *mac, int bss);
	void (*key)(int w, int idx, const uint8_t *key);
	void (*rates)(int w, const uint16_t *r);
	void (*ht)(int w, const uint8_t *ht, const uint8_t *vht);       /* what a client with QoS can do: bodies of elements 45 and 191, or 0. Before rates and key */
	uint32_t (*caps)(uint8_t ht[26], uint8_t vht[12]);              /* what we can do; returns the length of vht, 0 = none */
	void (*ba_rx)(int w, const uint8_t *mac, int tid, int ssn, int size);
	void (*ba_tx)(int w, int tid, int ssn, int size);
	void (*station)(const uint8_t *mac, const uint8_t *bssid);      /* our address as a station; mac 0 = not on this radio */
	void (*away)(int on); void (*power)(int half_dbm); void (*counts)(void); int (*stuck)(void); int (*dbm)(void); uint32_t (*busy)(void);
	uint16_t low, all;                                      /* rates for management frames and for broadcasts */
	uint8_t holds;                                          /* the radio itself keeps frames for sleeping clients and tells them in the beacon */
	uint8_t width;                                          /* widest channel, MHz */
};
extern const struct drv drv[NBAND];
/* what went over each network since the start; unlike the clients' own counters these never go back. air_*: microseconds, worked out from length and rate, by radio */
struct cnt { uint64_t rxb, txb; uint32_t rxp, txp, retries, fail, drops, txm, txbc, rxm, rxbc, rxbad, rxdrop, refused; };        /* rxbad: could not be decrypted; rxdrop: repeats, pieces, forgeries; refused: blocked clients that tried */
extern uint32_t air_tx[NBAND], air_rx[NBAND];
extern struct band { uint8_t on, n, chan, width, away, call; } band[NBAND];     /* n: networks served; away: listening on another channel; call: the radio knows our address for probe requests */
#define EACH_BSS(b) for (int b = 0; b < UP; b++) if (b % NBSS < band[b / NBSS].n)
struct apnet { char ssid[33], psk[65]; uint8_t hide, isolate; int16_t vid; uint8_t wds, sae, pmf; uint32_t rekey; };   /* psk "" = open; vid: 0 = the main network, else its VLAN, -1 = set-up hotspot, cut off from everything. psk: 64 characters = the key itself in hex. wds: only as uplink, a UniFi mesh: 4-address frames.
	sae: 0 WPA2, 1 WPA2 and WPA3, 2 WPA3 only. pmf: management frames protected, 1 for whoever can, 2 for all; with sae at least the same number. rekey: new group key after so many seconds, 0 = never */
struct sta { uint8_t mac[6], used, bss, assoc, keyed, ps, qn, cls, hs, tries, cap; int8_t rssi; int16_t fine; int rxrate; uint32_t seen, since, at; uint64_t rxb, txb; uint32_t rxp, txp;
	uint8_t snonce[32], anonce[32], ptk[48], rsn[64]; uint64_t replay, pn, rpn[18]; struct pkt *q;
	uint8_t wmm, ht, sgi, two, agg, token, cnt; uint16_t seq[8]; uint32_t aggat; int txrate, rc, good, bad, hold; uint32_t rcat, retries, fail, rep, txat; uint8_t vht, bw, most, mcs;           /* 802.11n and ac; bw: 0-2 = 20, 40, 80 MHz, most: what it said first (| 16 = two streams); mcs: highest; agg: 1 asked, 2 on; rc: place in the rate ladder */
	uint8_t akm, pmf, sae, gone, sq, sqid[2], rsnx[8]; uint32_t sqat; struct pmksa *pm; };        /* akm: 2 WPA2, 8 WPA3; sae: just proved its password with SAE, 2 = by hash to element; sq: SA Query asked so many times, gone: without answer; rpn[17]: management frames */
struct pkt { struct pkt *next; uint32_t at; struct rxinfo r; uint16_t n; uint8_t b[1620]; };
extern struct sta sta[NSTA + 1];        /* the last one is the access point we are joined to */
extern struct bss { struct apnet n; uint8_t mac[6], pmk[32], gtk[16], ngtk[16], kid, rolling, beacon[400]; int bn, tim; uint64_t gpn; struct pkt *q; int qn; struct bip igtk, nigtk; uint32_t gkat; } bss[2 * NBSS + 1];
/* joined to another access point as a station, for the extender role */
#define UP (2 * NBSS)
extern struct sta *const up;
extern struct cnt tally[2 * NBSS + 1];
enum { UP_OFF, UP_AUTH, UP_ASSOC, UP_KEYS, UP_ON };
extern struct uplink { uint8_t bssid[6], g; int st, wds, bad_password; const char *why; uint32_t heard, since; } uplink;                /* g: the radio it is on */
static inline int band_of(int b) { return b == UP ? uplink.g : b / NBSS; }
void up_join(const struct apnet *n, const uint8_t *bssid, int chan, int width, const uint8_t *rsn);        /* rsn: elements 48 and 244 from its beacon, one after the other, then a zero */
void up_leave(const char *why);
void up_probe(int g, const char *ssid); /* asks a network, maybe hidden, to show itself on the channel we are on now */
void up_send(const uint8_t *e, uint32_t n);             /* Ethernet frame, source address already ours, or with uplink.wds any */
void ap_away(int g, int on);                                   /* 1: listening on another channel, keep packets */
void ap_start(int g, const struct apnet *n, int count, int chan, int width);              /* count 0 = nothing on the air */
void ap_frame(int g, const uint8_t *f, uint32_t n, const struct rxinfo *r);
void ap_tick(void);                     /* handshake repeats, silent clients */
int ap_send(const uint8_t *f, uint32_t n, const struct sta *from, int vid);      /* Ethernet frame towards the clients; 1 = was for a client only */
void ap_kick(const uint8_t *mac);
void net_arrived(const struct sta *s);
void ap_moved(const uint8_t *mac, int sure);      /* a broadcast with this sender came from the home network */
int ap_work(void);                      /* a short step of WPA3 arithmetic, to be called again and again from the main loop; 0 = nothing to do */
/* crypto, for tests */
void hmac_sha1(const uint8_t *k, uint32_t kn, const uint8_t *d, uint32_t n, uint8_t out[20]);
void pbkdf2(const char *pass, const uint8_t *salt, uint32_t sn, uint8_t pmk[32]);
/* given by the rest of the program */
void from_up(uint8_t *f, uint32_t n);                   /* Ethernet frame from the access point above; may be changed */
void air_to_wire(const uint8_t *f, uint32_t n, const struct sta *s);         /* Ethernet frame from a client, for the wire or for us */
int ap_blocked(const uint8_t *mac);
