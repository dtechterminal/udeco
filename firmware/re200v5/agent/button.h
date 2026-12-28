/* SPDX-License-Identifier: GPL-2.0-or-later */
/* WPS button (stock GPIO 38, active low): two short presses toggle extender/AP mode. */
#pragma once
#include <stdint.h>
enum { MODE_EXTENDER = 0, MODE_AP = 1 };
struct btn { int raw, down; uint32_t since, pressed, last; int count; };
/* Feed the level every ~10-50 ms; returns 1 once per accepted double press. */
static inline int btn_poll(struct btn *b, int level, uint32_t now)
{
	if (level != b->raw) { b->raw = level; b->since = now; }
	if (b->count == 1 && !b->down && !b->raw && now - b->last > 1000)
		b->count = 0;                                   /* second press never came */
	if (now - b->since < 30 || b->down == b->raw)
		return 0;                                       /* bouncing, or no change */
	b->down = b->raw;
	if (b->down) { b->pressed = now; return 0; }
	if (now - b->pressed > 700) { b->count = 0; return 0; } /* a hold is not a press */
	b->last = now;
	if (++b->count < 2)
		return 0;
	b->count = 0;
	return 1;
}
/* All LEDs together after an accepted change: 5 flashes of 200 ms. 1 on, 0 off, -1 finished. */
static inline int flash_led(uint32_t since_change)
{
	return since_change >= 2000 ? -1 : !(since_change / 200 & 1);
}
