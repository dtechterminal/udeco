/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Flight record: stage codes in the loader's boot log, one sector that only the loader erases, at a start that finds it full. The loader looks at
 * ENTRY_TRY (written by it before each start) and ENTRY_OK and skips the rest; three TRY without an OK end in its upload mode. */
#include "../loader/core.h"
#include "app.h"
static int mark(u8 v, u32 leave)        /* one byte at the end, if "leave" more would still fit */
{
	u8 b[64], c; u32 used = 0;
	for (u32 o = 0; o < SECTOR; o += sizeof b) { if (flash_read(STATE_OFF + o, b, sizeof b)) return -1; for (u32 i = 0; i < sizeof b; i++) if (b[i] != 0xff) used = o + i + 1; }
	return used + leave >= SECTOR || flash_prog_raw(STATE_OFF + used, &v, 1) || flash_read(STATE_OFF + used, &c, 1) || c != v ? -1 : 0;
}
int mark_good(void) { return mark(ENTRY_OK, 0); }
int mark_recovery(void) { int r = stage(ST_PLANNED); for (int i = 0; i < MAX_FAILS; i++) r |= mark(ENTRY_TRY, 0); return r; }
/* A run may last for months: what is only good to know is written once, and the end of the sector is kept for what decides something */
static u32 once;
int stage(int code)
{
	u32 bit = 1u << (code & 15);
	if (code >= ST_RADIO && code <= ST_CLIENT) { if (once & bit) return 0; once |= bit; return mark(code, 64); }
	return mark(code, code == ST_RADIO5 ? 48 : code > ST_RADIO5 ? 32 : 0);          /* a start of the 5 GHz radio only when its end can be noted too */
}
int last_run(struct lastrun r[2])
{
	struct lastrun cur = { 0 }; u8 b[64]; int tries = 0;
	r[0] = r[1] = cur;
	for (u32 o = 0; o < SECTOR; o += sizeof b) {
		if (flash_read(STATE_OFF + o, b, sizeof b)) return -1;
		for (u32 i = 0; i < sizeof b; i++) {
			u8 c = b[i]; if (c == 0xff) continue;
			if (c == ENTRY_TRY) { r[1] = r[0]; r[0] = cur; cur = (struct lastrun){ .seen = 1 }; tries++; continue; }
			if (c == ENTRY_OK) tries = 0;
			cur.end = c; if (c >= ST_RADIO && c <= ST_RADIO5_LONG) cur.stage = c; if (c >= ST_RADIO5 && c <= ST_RADIO5_LONG) cur.five = c;
		}
	}
	return r[0].seen ? tries : -1;
}
const char *five_risk(const struct lastrun r[2], int tries)
{
	int bad = r[0].seen && r[0].end != ST_PLANNED, bad2 = bad && r[1].seen && r[1].end != ST_PLANNED;
	if (tries >= MAX_FAILS) return "the last starts did not succeed, and this is the last one before the recovery loader. The next restart tries again";
	if (bad && r[0].five == ST_RADIO5) return "the unit restarted by itself while this radio was starting. The next restart tries again";
	if (bad2 && r[0].five == ST_RADIO5_UP && (r[1].five == ST_RADIO5_UP || r[1].five == ST_RADIO5)) return "the unit restarted by itself twice, each time within an hour of starting this radio. The next restart tries again";
	return 0;
}
