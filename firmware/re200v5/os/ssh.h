/* SPDX-License-Identifier: GPL-2.0-or-later */
#pragma once
#include <stdint.h>
/* the part above TCP; ssh.c has both */
struct ssh_out { uint8_t b[3072]; uint32_t n; int end; };                       /* what goes to the other side; end: hang up when it has arrived */
void ssh_open(struct ssh_out *o);
uint32_t ssh_eat(struct ssh_out *o, uint8_t *in, uint32_t n);                   /* decrypts in place; bytes used up */
void ssh_late(struct ssh_out *o);                                              /* now and then, when everything has arrived */
/* TCP */
void ssh_in(const uint8_t *mac, const uint8_t *ip, const uint8_t *t, const uint8_t *d, uint32_t n);
void ssh_tick(void);
/* provided by app.c */
int app_ssh_from(const uint8_t ip[4]);                                          /* may this address log in now? */
void app_set_adopt(const char *url, const char *key);
/* net.c */
void net_seg(int fl, const uint8_t *mac, const uint8_t *ip, uint16_t lp, uint16_t rp, uint32_t sq, uint32_t ak, uint32_t win, const uint8_t *d, uint32_t n);
/* sae.c: a fresh key pair on P-256 and the secret shared with peer (x, y); not 0: peer is no point */
int p256_dh(const uint8_t peer[64], uint8_t pub[64], uint8_t secret[32]);
