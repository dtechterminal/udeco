/* SPDX-License-Identifier: GPL-2.0-or-later */
/* TKIP, receiving only: broadcasts of an older router that offers WPA and WPA2 together. We never send with it. */
#pragma once
#include <stdint.h>
#define TKIP_KEY 24                     /* what we need of the 32-byte group key: cipher key, then the check key of the router's direction */
enum { TKIP_BAD = -1, TKIP_FORGED = -2 };
void tkip_mix(const uint8_t tk[16], const uint8_t ta[6], uint64_t tsc, uint8_t key[16]);       /* both phases: the RC4 key of one packet */
uint64_t tkip_start(const uint8_t rsc[8]);      /* counter of the key message -> lowest packet number to accept */
/* f: 802.11 frame from an access point, header of h bytes, n in all; o gets header and payload. Returns the payload's length or an error.
 * next: lowest packet number to accept, moved on here. */
int tkip_open(const uint8_t *key, uint64_t *next, const uint8_t *f, uint32_t h, uint32_t n, uint8_t *o);
