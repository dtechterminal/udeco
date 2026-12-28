/* SPDX-License-Identifier: GPL-2.0-or-later */
/* WPA3: SAE (group 19) as access point and as station, SHA-256 key derivation, protection of broadcast management frames (BIP). Only computation: frames go in and come out through calls.
 *
 * Use: sae_net_set() for each network when the settings change. Every SAE authentication frame goes to sae_in(), which only looks at it and
 * never computes for long. The main loop calls sae_work() again and again while it returns 1, polling the radio in between, and sae_tick() now and then. */
#pragma once
#include <stdint.h>
typedef uint32_t fe[8];                 /* number below 2^256, least significant word first */
struct pt { fe x, y, z; };              /* point of the curve, projective, Montgomery form */

/* ---- SHA-256, AES-CMAC ---- */
struct seg { const void *p; uint32_t n; };      /* data in pieces */
struct sha256 { uint32_t h[8], n; uint8_t b[64]; };
void sha256_init(struct sha256 *s);
void sha256_add(struct sha256 *s, const void *p, uint32_t n);
void sha256_end(struct sha256 *s, uint8_t out[32]);
void hmac_sha256(const void *k, uint32_t kn, const struct seg *d, int count, uint8_t out[32]);
void kdf_sha256(const uint8_t *k, uint32_t kn, const char *label, const void *ctx, uint32_t cn, uint8_t *out, uint32_t n);      /* IEEE 802.11 KDF-Hash-Length; n in bytes */
void aes_cmac(const uint8_t k[16], const struct seg *d, int count, uint8_t mac[16]);    /* also the EAPOL-Key MIC of AKM 8 and 6 */
void wpa3_ptk(const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t an[32], const uint8_t sn[32], uint8_t ptk[48]);   /* KCK, KEK, TK for AKM 8 and 6 */
int same_ct(const void *a, const void *b, uint32_t n);          /* 1 = equal; takes the same time either way */
void sae_random(uint8_t *p, uint32_t n);        /* rnd32() put through SHA-256 */

/* ---- BIP: IGTK (key ids 4, 5), for beacons BIGTK (6, 7) ---- */
#define BIP_ROOM 18
struct bip { uint8_t key[16]; uint16_t id; uint64_t ipn; };     /* ipn: last one sent or received */
uint32_t bip_add(struct bip *k, uint8_t *f, uint32_t n);        /* f: 802.11 frame with BIP_ROOM bytes free behind it; new length */
int bip_ok(struct bip *k, int count, const uint8_t *f, uint32_t n);     /* 1 = genuine and not a repeat. The last BIP_ROOM bytes are not part of the message */
#define BIP_KDE 30
void bip_kde(const struct bip *k, uint8_t out[BIP_KDE]);        /* for message 3 and the group key message */
int bip_from_kde(struct bip *k, const uint8_t *kde, uint32_t n);        /* 1 = taken */

/* ---- SAE ---- */
#define NSAE 6                  /* exchanges at a time */
#define SAE_CLOG 3              /* from this many open ones on, clients must first repeat a token */
#define SAE_SYNC 5              /* repeats of a frame before giving up */
#define SAE_RETRY 700           /* ms, station side. An access point answers repeats, it does not repeat by itself */
#define SAE_WAIT 5000           /* ms, access point side: for the client's confirm */
#define SAE_KEEP 10000          /* ms, to answer a repeated confirm after success */
enum { SAE_HNP = 1, SAE_H2E = 2 };      /* ways to the password element: hunting and pecking, hash to element */
struct sae_net { const char *ssid, *pw; struct sae_net *next; uint8_t modes, ready, listed; struct pt pt; };
enum { SAE_FREE, SAE_COMMIT, SAE_COMMITTED, SAE_KEY, SAE_KEYED, SAE_ACCEPTED, SAE_DEAD };       /* COMMIT and KEY: computing */
enum { SAE_OK, SAE_WRONG, SAE_REFUSED, SAE_TIMEOUT };
struct sae { struct sae_net *net; uint8_t own[6], peer[6], st, h2e, client, told, sync, why, have, nrej; uint16_t sc, status; uint32_t at;
	uint8_t scalar[32], elem[64], pscalar[32], pelem[64], conf[34], rej[32], kck[32], pmk[32], pmkid[16]; fe rnd; struct pt pwe; };
extern struct sae saes[NSAE];
/* n, ssid and pw must stay where they are. Ends all exchanges of this network. pw 0 or "" = network without SAE */
void sae_net_set(struct sae_net *n, const char *ssid, const char *pw, int modes);
int sae_start(struct sae_net *n, const uint8_t own[6], const uint8_t peer[6], int h2e);         /* as a station; one at a time. 0 = begun. h2e: the access point's RSNXE offers it */
void sae_in(struct sae_net *n, const uint8_t own[6], const uint8_t peer[6], const uint8_t *b, uint32_t len);    /* body of an authentication frame, from the algorithm number (3) on */
int sae_work(void);                     /* one short step of computation; 0 = nothing to do */
void sae_tick(void);
void sae_end(struct sae *s);            /* wipe */
/* given by the rest of the program */
void sae_tx(const uint8_t own[6], const uint8_t peer[6], const uint8_t *b, uint32_t n);         /* authentication frame body; called from all of the above. Must not poll the radio */
void sae_result(struct sae *s, int why);        /* from sae_work and sae_tick only. SAE_OK: copy pmk and pmkid. SAE_WRONG: other password. SAE_REFUSED: s->status. Silent clients are not reported */
