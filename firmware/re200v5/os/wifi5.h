/* SPDX-License-Identifier: ISC */
/* 5 GHz radio: MT7663 on PCIe with MediaTek's offload firmware, after Linux's mt7615/mt76_connac driver (Copyright MediaTek Inc., Roy Luo, Ryder Lee, Felix Fietkau, Lorenzo Bianconi, ISC).
 * Same calls as wifi2.h. Different from the 2.4 GHz radio:
 * - The radio's own firmware sends the beacons, writes their TIM element, and holds frames for sleeping clients and broadcasts until the right moment.
 *   Hand unicast frames for a sleeping client to wifi5_tx at once; a bit set in the TIM here never reaches the air.
 * - Most calls about clients are commands with an answer. They run the receiver meanwhile, but wifi5_rx is not called again before they return.
 * - wifi5_ht resets the client's table entry: call it before wifi5_rates and wifi5_key. */
#pragma once
#include "wifi2.h"                              /* struct rxinfo, TX_* */
/* struct rxinfo from this radio: ht = 0 (802.11a), 1 (802.11n), 2 (802.11ac); rate: 11a = the code W5_OFDM takes, else
 * MCS 0..15 (n) or MCS | (streams - 1) << 4 (ac) in bits 4:0, width 0/1/2 = 20/40/80 MHz in bits 6:5, short guard interval in bit 7 */
/* rates for wifi5_tx and wifi5_rates */
#define W5_BW(w) ((w) << 13)                    /* 0, 1, 2 = 20, 40, 80 MHz */
#define W5_SGI 0x8000                           /* only for a fixed rate; in the table the client's abilities decide */
#define W5_OFDM(c) (0x1040 | (c))               /* 6 9 12 18 24 36 48 54 Mbit/s = 11 15 10 14 9 13 8 12 */
#define W5_HT(mcs) (0x1080 | ((mcs) >> 3) << 9 | (mcs))
#define W5_VHT(streams, mcs) (0x1100 | ((streams) - 1) << 9 | (mcs))
#define W5_LOWEST W5_OFDM(11)
int wifi5_init(const uint8_t *cal);             /* handed to hw5_init, whose failures and "stopped" (above 0) come back unchanged. 0 = ready. All networks and clients are gone afterwards */
void wifi5_off(void);                           /* the chip in reset, everything forgotten */
int wifi5_channel(int ch, int width, int centre);       /* width 20, 40 or 80 MHz; centre 0 = the usual one */
void wifi5_poll(void);
extern uint32_t wifi5_frames;                    /* taken from the receive ring */
int wifi5_tx(int q, int wcid, const uint8_t *f, uint32_t n, uint32_t rate, uint32_t flags, const uint8_t *pn);  /* rate 0 = the client's table, else W5_*; a 2.4 GHz-only rate becomes 6 Mbit/s */
void wifi5_ap(const uint8_t *const *mac, int n, int tu);
void wifi5_client(int w, const uint8_t *mac, int bss);  /* mac 0 = remove. w 1..24 clients, 25 the access point above us */
void wifi5_key(int w, int idx, const uint8_t *key);     /* AES-CCMP; w = 126 - bss for the group key */
void wifi5_bip(int bss, int idx, const uint8_t *key);   /* written, not used by anything yet: key for protected broadcast management frames (idx 4 or 5) */
void wifi5_rates(int w, const uint16_t *r);     /* four steps of W5_*, two tries each. All must have the same width */
void wifi5_ht(int w, const uint8_t *ht, const uint8_t *vht);    /* a client with QoS: bodies of its elements 45 (26 bytes) and 191 (12 bytes), or 0 */
uint32_t wifi5_caps(uint8_t ht[26], uint8_t vht[12]);   /* our own, for the current width; returns the length of vht to send: 12, or 0 below 80 MHz */
void wifi5_ba_rx(int w, int tid, int ssn, int size);    /* size 0 = off */
void wifi5_ba_tx(int w, int tid, int ssn, int size);
void wifi5_power(int half_dbm);                 /* upper limit for both antennas together, from the next channel change */
void wifi5_counts(void);
int wifi5_stuck(void);
void wifi5_station(const uint8_t *mac, const uint8_t *bssid);   /* our address as a station; network number 4. mac 0 = no longer */
void wifi5_away(int on);                        /* 1 = no beacons for now. Set it before going to another channel to listen */
int wifi5_noise(void);                         /* dBm, 0 = not known */
void wifi5_air(uint32_t *tx, uint32_t *rx, uint32_t *other);     /* microseconds since the last call: our own sending, frames for us, frames of other networks */
uint32_t wifi5_busy(void);                      /* microseconds the channel was busy since the last call */
int wifi5_dbm(void);
int wifi5_dbm_max(int ch);                      /* what the calibration allows on this channel */
uint32_t wifi5_kbps(uint32_t rate);             /* of a W5_* value */
uint32_t wifi5_rxrate(const struct rxinfo *r);  /* W5_* value of a received frame */
/* given by the rest of the program */
void wifi5_rx(const uint8_t *f, uint32_t n, const struct rxinfo *r);
void wifi5_sent(int w, int step, int tries, int ok, uint32_t rate);     /* rate: 12 bits as in W5_* */
uint32_t wifi5_beacon(int bss, const uint8_t **f);      /* asked every beacon period; the radio gets a copy when it has changed. At most 480 bytes */
int wifi5_afterbeacon(int bss);                 /* right after wifi5_beacon: may send held broadcasts on queue 8 */
