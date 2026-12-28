/* SPDX-License-Identifier: GPL-2.0-or-later */
/* UniFi inform packets, JSON and system_cfg, after udeco's internal/inform, device and translate. */
#pragma once
#include <stdint.h>
#include <stddef.h>
#define DEFAULT_KEY "ba86f2bbe107c7c57eb5f2690775c712"
void aes_key(const uint8_t k[16], uint8_t w[176]);
void aes_enc(const uint8_t w[176], const uint8_t in[16], uint8_t out[16]);
void aes_dec(const uint8_t w[176], const uint8_t in[16], uint8_t out[16]);
uint8_t aes_sub(uint8_t x);                                          /* the S-box */
void aes_block(const uint8_t k[16], const uint8_t in[16], uint8_t out[16]);
enum { AES_ENC = 1, AES_CBC = 2 };                                    /* without AES_CBC: ECB */
void aes_soft(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n);   /* whole blocks, in place */
extern int (*aes_engine)(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n);        /* hardware, or 0; not 0 returned = nothing done */
void aes_bulk(const uint8_t k[16], int mode, const uint8_t iv[16], uint8_t *d, uint32_t n);   /* engine for long pieces, else software */
int hex2bin(const char *h, uint8_t *b, int n);                        /* 0 = exactly n bytes of hex */
long inform_encode(const uint8_t mac[6], const char *key, int gcm, const uint8_t iv[16], const char *js, size_t n, uint8_t *out, size_t cap);
long inform_decode(const uint8_t *p, size_t n, const char *key, char *out, size_t cap); /* JSON length, NUL added; -1 */
int json_get(const char *js, const char *key, char *out, size_t cap); /* top-level string or number; length or -1 */
struct sb { char *p; size_t n, cap; int over; };
void sb_f(struct sb *s, const char *f, ...) __attribute__((format(printf, 2, 3)));
void sb_js(struct sb *s, const char *v);                              /* quoted JSON string */
const char *cfg_get(const char *cfg, const char *key, char *out, size_t cap); /* NULL = absent */
void cfg_filter(const char *in, struct sb *out);                      /* only the keys used below */
struct vap { char ssid[33], id[32], dev[16], ifn[16], br[16]; int vlan, hide, isolate, sae, pmf, rekey; char psk[65]; };      /* sae: 1 WPA2 and WPA3, 2 WPA3 only; pmf: 0 off, 1 optional, 2 required; rekey: seconds, 0 never */
struct radio { int na, channel, autoch, width, nvap, skipped; char why[100]; struct vap v[4]; };
/* hostapd configuration of one band. Returns the SSIDs served; 0 = radio stays off. */
int hostapd_conf(const char *cfg, int na, int force_channel, int novlan, const char *ifn, const uint8_t base[6], struct sb *out, struct radio *r);
/* wpa_supplicant configuration for the site's mesh; dev = its devname in system_cfg. 0 = none sent */
struct mesh { char ssid[33], dev[16], psk[65]; int v3; uint8_t parent[2][6]; };       /* parent: devices chosen in the controller, first and second choice; zeros = none */
int mesh_conf(const char *cfg, struct sb *out, struct mesh *m);
