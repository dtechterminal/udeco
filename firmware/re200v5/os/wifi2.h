/* SPDX-License-Identifier: ISC */
/* 2.4 GHz radio inside the MT7628, after Linux's mt7603 driver (Copyright Felix Fietkau and others, ISC). */
#pragma once
#include <stdint.h>
struct rxinfo { int8_t rssi; uint8_t chan, wcid, unicast, decrypted, ht, rate; uint32_t pn_lo, pn_hi; };
int wifi2_init(const uint8_t *eeprom);          /* 0 = radio firmware runs and the MAC is set up */
int wifi2_channel(int ch);
void wifi2_poll(void);
#define TX_NOACK 1
#define TX_AGG 2             /* may travel in an aggregate */
#define TX_REPORT 4
#define TX_BSS(n) ((uint32_t)(n) << 8)
uint8_t *wifi2_room(int q);                      /* where the next frame for this queue may be built; pass that address to wifi2_tx then. 0: build it elsewhere, wifi2_tx copies */
extern uint32_t wifi2_frames;                    /* taken from the receive ring */
int wifi2_tx(int q, int wcid, const uint8_t *f, uint32_t n, uint32_t rate, uint32_t flags, const uint8_t *pn);
void wifi2_ap(const uint8_t *const *mac, int n, int tu);
void wifi2_client(int w, const uint8_t *mac, int bss);
void wifi2_key(int w, int idx, const uint8_t *key);
void wifi2_rates(int w, const uint16_t *r);
void wifi2_ht(int w, int factor, int density, int sgi);
void wifi2_ba_rx(const uint8_t *mac, int tid);
void wifi2_ba_tx(int w, int tid, int size);
void wifi2_sent(int w, int step, int tries, int ok, uint32_t rate);     /* called for a TX_REPORT frame: which of the four rates it ended on */
uint32_t wifi2_beacon(int bss, const uint8_t **f);      /* called for these two before each beacon */
int wifi2_afterbeacon(int bss);                         /* sends the waiting broadcasts on queue 8, returns how many */
void wifi2_power(int half_dbm);                 /* upper limit, from the next channel change */
void wifi2_counts(void);
int wifi2_stuck(void);
void wifi2_station(const uint8_t *mac, const uint8_t *bssid);   /* our address as a station; network number 4 */
void wifi2_away(int on);                        /* 1 = no beacons for now */
uint32_t wifi2_busy(void);                      /* microseconds the channel was busy since the last call */
int wifi2_dbm(void);                            /* both antennas together */
void wifi2_rx(const uint8_t *f, uint32_t n, const struct rxinfo *i);    /* called for every 802.11 frame received */
void board_udelay(uint32_t us);
void board_lowpower(void);
void board_slow(int on);
void board_socket(int on);       /* the Ethernet socket's power */
void board_flush(void);          /* write back and empty the caches */
