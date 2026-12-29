/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Small network stack: ARP, ping, DHCP client, one outgoing TCP connection at a time, UDP log broadcast. */
#pragma once
#include <stdint.h>
#include <stddef.h>
/* the board (main.c) or the test program (host.c) provides these */
void eth_send(const uint8_t *f, uint32_t n);
uint32_t now_ms(void);
void idle(void);                        /* take waiting frames, kick the watchdog, look at the buttons */
uint32_t rnd32(void);
void logf_(const char *f, ...) __attribute__((format(printf, 1, 2)));

extern uint8_t my_mac[6];
struct lease { uint8_t ip[4], mask[4], gw[4], srv[4], opt43[64]; int n43, ok; };
extern struct lease lease;
struct netstat { uint64_t rxb, txb; uint32_t rxp, txp, rxm, rxe, txe, txd; };           /* the cable, in either role. rxm: broadcasts and multicasts; rxe, txe: damaged, counted by the switch; txd: dropped, the cable was full */
extern struct netstat nst;
uint32_t now_us(void);                  /* for differences up to an hour */
/* devices that introduce themselves on the cable (LLDP). Only while the home network is on it. We do the same there once lldp_about is set */
#define NLLDP 4
struct lldp { uint8_t kind, n, ip[4][17]; char chassis[64], port[64]; uint32_t at, life; };     /* kind: of the chassis name, 802.1AB table 8-2; ip: length, then the address */
extern char lldp_about[80]; extern const char lldp_name[];
const struct lldp *lldp_at(int i);      /* 0 = nobody there, or not heard for too long */
/* path monitoring: echoes to the gateway, the device at the other end of the cable, and addresses named by the controller */
enum { PATH_GATEWAY = 1, PATH_UPLINK, PATH_HOST }; enum { PATH_PENDING, PATH_REACHABLE, PATH_UNREACHABLE };
struct probe { uint8_t type, ip[4], state, lost, phase, begun; uint16_t seq; uint32_t key[2], at, asked, us, done, samples, answered, lat, jit; int64_t lat_m, jit_m, loss_m; };        /* times in microseconds, loss in 1/100000; _m: averages, times 65536 */
#define NPATH 8
extern struct path { uint8_t n; uint16_t every, size; uint32_t timeout, ema; struct probe t[NPATH]; } path;     /* n 0 = off; every: seconds, timeout: ms, ema: samples averaged */
int net_behind(int i, uint8_t mac[6], uint32_t *age);   /* extender role: devices on the cable; -1 = end of the list, 0 = empty place */
/* where the home network is: 0 = on the wire, 1 = above us in the air. lan: in the second case devices on the wire are served too */
extern int wan_air, lan_wire;
void net_role(int air, int lan);
int net_vlan_ok(int vid);                /* tagged frames of this VLAN have come over the wireless link */
void net_vlan_reset(void);
void net_vlan_ask(int vid);              /* sends a question any DHCP server there answers */
void net_ask_parents(void);             /* UniFi discovery: devices answer with their own address */
void mat_up(uint8_t *f, uint32_t n, const uint8_t *me);
int mat_down(uint8_t *f, uint32_t n);
void mat_tick(void);
void mat_forget(const uint8_t *mac, int away);
void mat_again(void);
/* web server: called with a whole request in c->in; fills the answer */
#define NCONN 6
struct conn { uint8_t st, hot, mac[6], ip[4], up, act; uint16_t rp; uint32_t rcv, iss, una, nxt, top, mss, born, at, rto, tries, wnd, got, cap, hn, bn; uint8_t *in; const uint8_t *body; char head[400], text[7000], small[2048]; };
void web_request(struct conn *c, char *body, uint32_t n);
void web_sent(struct conn *c);                          /* the answer has arrived */
uint8_t *board_big(uint32_t *cap);                      /* room for a new program */
extern const uint8_t hot_ip[4];
void net_input(const uint8_t *f, uint32_t n);
void net_timer(int link);
void udp_broadcast(uint16_t port, const void *p, uint32_t n);
int arp_ip(const uint8_t mac[6], uint8_t ip[4]);
int arp_mac(const uint8_t ip[4], uint8_t mac[6]);
/* sends head+body to ip:port and collects the answer until full() says so, the peer closes, or time runs out; bytes received or -1 */
long tcp_talk(const uint8_t ip[4], uint16_t port, const void *head, uint32_t hn, const void *body, uint32_t bn, uint8_t *in, uint32_t cap, int (*full)(uint8_t *in, uint32_t n), uint32_t timeout);
