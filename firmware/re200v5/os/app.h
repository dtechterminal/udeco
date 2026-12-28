/* SPDX-License-Identifier: GPL-2.0-or-later */
/* what the board (main.c) or the test program (host.c) provides */
#pragma once
#include <stdint.h>
#define DATA_SIZE 0x4000u               /* flash 0x3e6000: settings, two copies */
int data_read(uint32_t off, void *p, uint32_t n);
int data_erase(uint32_t off);
int data_prog(uint32_t off, const void *p, uint32_t n);
int mark_good(void);                    /* tell the loader this start worked */
enum { ST_PLANNED = 0x10, ST_CRASH, ST_RADIO, ST_RADIO_UP, ST_SCAN, ST_SERVE, ST_CLIENT, ST_RADIO5, ST_RADIO5_UP, ST_RADIO5_OFF, ST_RADIO5_LONG };       /* flight record, kept in flash (record.c). RADIO5: the 5 GHz radio is being started, or used for the first time; UP: it has run for a while and the start counts as good; LONG: for an hour; OFF: it failed in an orderly way */
int stage(int code);                    /* 0 = written */
int mark_recovery(void);                /* ask the loader for its upload mode at the next start; 0 = written */
struct lastrun { uint8_t seen, end, stage, five; };     /* last code; last one that tells how far it came; last one about 5 GHz */
int last_run(struct lastrun r[2]);      /* the run before this one and the one before that. Returns the starts since the last good one, this one included; -1 = no record */
const char *five_risk(const struct lastrun r[2], int tries);    /* why the 5 GHz radio had better stay off in this run, 0 = no reason */
void board_recovery(void) __attribute__((noreturn));    /* restart into the loader's upload mode */
void console(const char *s);
int link_up(void);                      /* 0, 10 or 100 */
int link_full(void);                    /* the cable runs in both directions at once */
void memory(uint32_t *total, uint32_t *used);
void lights(unsigned mask);
enum { LAMP_POWER = 1, LAMP_2G = 2, LAMP_5G = 4, LAMP_GOOD = 8, LAMP_WEAK = 16, LAMP_LAN = 32, LAMP_WPS = 64 };         /* good, weak: signal of the network that is extended */
unsigned wlan_lamps(void);              /* those of the radios, as the stock firmware has them */
void board_restart(void) __attribute__((noreturn));
const uint8_t *calibration(void);       /* 4 KB radio calibration sector */
void wlan_tick(void);
/* networks heard nearby */
enum { SEC_WEP = 1, SEC_WPA1 = 2, SEC_PSK = 4, SEC_SAE = 8, SEC_EAP = 16, SEC_CCMP = 32, SEC_TKIP = 64, SEC_GTKIP = 128, SEC_PMF = 256, SEC_ODD = 512,    /* PMF: insists on protected management frames, ODD: with a cipher we do not have */
	SEC_RSN = 1 << 10, SEC_PSKX = 1 << 11, SEC_SAEX = 1 << 12, SEC_EAP3 = 1 << 13, SEC_OWE = 1 << 14, SEC_GCMP = 1 << 15, SEC_GCMP256 = 1 << 16, SEC_TKIP1 = 1 << 17, SEC_CCMP1 = 1 << 18, SEC_EAP1 = 1 << 19 };       /* only for the report. RSN: WPA2 or later; X: a kind we cannot join; EAP3: WPA3 Enterprise; 1: said by the old WPA element */
struct near { uint8_t bssid[6], ch, wide, rsn[64]; int8_t rssi; char ssid[33]; int8_t side; uint8_t adhoc; uint32_t sec, seen, bad; };     /* side: 40 MHz on 2.4 GHz reach up (1) or down (-1); bad: joining failed, not before this time again */
#define NNEAR 160
extern struct near near[NNEAR]; extern int nnear;
#define NCHAN 25
extern const uint8_t chans[2][NCHAN + 1];       /* the channels of each band, 0 = end */
int chan_at(int g, int ch);             /* place in that list, -1 = none */
extern struct use { uint8_t on, total, tx, rx; int8_t noise; } use[2];     /* our own channel over the last seconds, percent: busy, our sending, frames for us. on: measured */
extern struct survey { int on, done; uint32_t at, end; uint8_t have, bad, util[NCHAN]; int8_t loud[NCHAN]; } survey[2];         /* on: 1 running, 2 asked for by the controller as spectrum scan, 3 as quick scan; done counts full rounds.
	have: figures for every channel, from the round that ended at "at"; bad: the last round, ended at "end", missed a channel and the figures are still the old ones */
int chan_ours(int g, int ch);           /* may a network of ours be there? */
int near_mid(const struct near *a);     /* channel number in the middle of its whole width */
void wlan_scan(int g, int kind);       /* g: 0 = 2.4 GHz, 1 = 5 GHz, -1 = all there are */
int wlan_scanning(void);
extern int wlan_air;                    /* 1 = extender role */
extern int wlan_hotspot;                /* the set-up hotspot is on the air */
const char *wlan_power(int g, int *top); /* the controller's preset for the sending power; top: the most this radio can do on its channel, dBm, 0 = not running */
const char *wlan_state(void);           /* for people */
const char *wlan_five(void);            /* why the 5 GHz radio is off; "" = it runs */
void wlan_five_no(const char *why);     /* before the start: leave it off */
void wlan_down(void);                   /* before a restart: the 5 GHz chip back in its loader */
void wlan_five_key(int l);               /* BENCH: one level further, after the last one off */
extern struct mesh mesh;                /* the site's UniFi mesh, "" = none (agent/proto.h) */
/* set on the web page */
struct webconf { char ssid[33], psk[65], ap_ssid[33], ap_psk[65], adm[73]; };
extern struct webconf web;
int app_mode(void);                     /* 1 = always extender, also with a cable */
void wlan_changed(void);                /* settings may differ now */
int wlan_up(void);
int wlan_elsewhere(void);               /* a radio listens on another channel right now */
extern uint32_t web_seen;               /* last use of the page over the set-up hotspot */
void flash_new(const uint8_t *img, uint32_t n) __attribute__((noreturn));      /* checked image into the program slot, then restart */
int image_ok(const uint8_t *img, uint32_t n);
const char *app_cfg(void);              /* the controller's settings, "" = none or not adopted */
void app_buttons(int reset, int wps);
const char *app_log(int *n);
void app_restart(const char *why);
void board_box(const char *); void board_box_open(void);      /* the last lines, kept over a restart */
uint32_t app_cpu(void);       /* per cent, over the last 30 seconds */
uint32_t board_spent(void); void board_load_log(void);   /* microseconds of work on packets since the start */
void app_flash(uint32_t n);     /* program waiting in board_big() */
void app_heard(const uint8_t *mac);     /* a sender on the home network */
int app_parent(void);                   /* is the device above us known by its own address? */
int app_good(void);                     /* this start is marked as good: a restart from now on is no failed start for the loader */
int app_adopted(void); const char *app_url(void); long app_uptime(void); int app_save(void); void app_always(int on); void app_factory(void);
extern const char build_name[];
void app_run(void) __attribute__((noreturn));
