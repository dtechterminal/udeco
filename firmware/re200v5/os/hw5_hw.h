/* SPDX-License-Identifier: ISC */
/* 5 GHz radio (MT7663 on PCIe), the lower half: link, DMA rings, firmware, command transport. After Linux's mt7615 driver (Copyright MediaTek Inc., Ryder Lee, Roy Luo, Felix Fietkau, Lorenzo Bianconi, ISC). */
#pragma once
#include <stdint.h>
enum {	HW5_STOPPED = 1,        /* stopped where hw5_level asked; the chip stays powered until hw5_off() */
	HW5_NOFW = -1, HW5_LINK = -2, HW5_CHIP = -3, HW5_OWN = -4, HW5_DMA = -5, HW5_PATCH = -6, HW5_RAM = -7, HW5_START = -8, HW5_CAL = -9, HW5_STALE = -13,
	HW5_TIMEOUT = -10, HW5_FULL = -11, HW5_ARG = -12 };
/* How far hw5_init goes, for a weak power supply. What each step switches on:
 * 1 PCIe clock, the chip out of reset, link trained, chip number read. Digital part only, no radio.
 * 2 also DMA, firmware loaded and started: both processors in the chip run, radio blocks get power, no transmission.
 * 3 also the calibration values. The first channel command after this turns on the receivers and runs the transmit calibration (short bursts of the power amplifiers): the step to watch. Beacons and traffic draw the most. */
#ifndef HW5_LEVEL
#define HW5_LEVEL 3
#endif
extern int hw5_level;
extern int hw5_fw;                      /* after init: 2 = access point firmware (MCU_EXT_CMD_* commands, 128 stations), 3 = client offload firmware (MCU_UNI_CMD_*, 32) */
/* cal: 0x600 bytes, at 0x800 in the calibration sector; 0 or damaged = use the values burnt into the chip. 0 = firmware runs and has the calibration, HW5_STOPPED, or an error with the chip back in reset. Takes about 2 s, at most 30. May be called again after a failure or hw5_stuck() */
int hw5_init(const uint8_t *cal);
void hw5_off(void);                     /* reset, clock off, as board_lowpower leaves it */
const uint8_t *hw5_eeprom(void);        /* the 0x600 bytes in use */
/* logical mt7663 addresses as in mt7615/regs.h with mt7663e_reg_map; ~0 while the chip is off */
uint32_t hw5_rr(uint32_t addr);
void hw5_wr(uint32_t addr, uint32_t val);
/* cmd: MCU_CMD / MCU_EXT_CMD / MCU_UNI_CMD / MCU_CE_CMD value of mt76_connac_mcu.h. 0 = accepted, > 0 = the firmware's own status, < 0 = HW5_*. n at most 1984. May be called from mac5_rx: waiting frames stay in the ring. Only when they fill it, and not from inside mac5_rx, some are thrown away, and mac5_rx sees the TXRX_NOTIFY packets among them.
 * An answer may take 3 s during the start and for a channel, else 0.5 s; after two that did not come nothing is waited for any more and hw5_stuck() says so */
int hw5_mcu(int cmd, const void *p, uint32_t n, int wait);
const uint8_t *hw5_reply(uint32_t *n);  /* what followed the header (28 bytes) in the last awaited reply, at most 512 */
/* ring 0 data, 1 management. txd: 32 bytes, packet format CT, TX_BYTES = 32 + n. The part that points to the frame is added here. The token comes back in a TXRX_NOTIFY packet once the frame is sent or dropped; the buffer is freed here, mac5_rx still sees the packet */
int hw5_tx(int ring, const uint8_t *txd, uint32_t tn, const uint8_t *frame, uint32_t n, int *token);
#define HW5_NTOK 128                    /* tokens are 0 .. HW5_NTOK - 1 */
int hw5_room(void);                     /* data frames that still fit */
void hw5_poll(void);
int hw5_stuck(int held); void hw5_queues(void);                /* call about once a second; 1 = needs hw5_init again. held: frames that wait for sleeping clients, no sign of trouble */
void hw5_counts(void);
/* provided by the upper half: every received packet except replies to commands, starting with its RXD; events nobody asked for come here too. b is uncached and only valid during the call */
void mac5_rx(const uint8_t *b, uint32_t n);
/* provided by the board: read from the firmware package (os/fw5.py) behind the program in flash. 0 = done */
int board_chip5(int run);                /* does firmware run in the chip? 0, 1: note it, where only a power cut erases it; -1: ask. An unknown state counts as running */
int board_fw5(uint32_t off, void *p, uint32_t n);
