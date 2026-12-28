/* host: does the loader accept, write and reload this image, and leave everything else alone? */
#include "core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static u8 fl[0x400000], o[0x400000], b[0x400000], d[0x400000];
int flash_read(u32 a, void *p, u32 n) { if (a + n > sizeof fl) return -1; memcpy(p, fl + a, n); return 0; }
int flash_erase_raw(u32 a) { memset(fl + a, 0xff, SECTOR); return 0; }
int flash_prog_raw(u32 a, const void *p, u32 n) { for (u32 i = 0; i < n; i++) fl[a + i] &= ((const u8 *)p)[i]; return 0; }
void eth_send(const u8 *f, u32 n) { (void)f; (void)n; } u32 now_ms(void) { return 0; } void say(const char *s) { fputs(s, stdout); }
int main(int c, char **v) { (void)c; FILE *f = fopen(v[1], "rb"); u32 n = fread(b, 1, sizeof b, f); struct img_hdr h; const char *e;
	for (u32 i = 0; i < sizeof fl; i++) fl[i] = rand(); memcpy(o, fl, sizeof fl);
	if (n > SLOT_SIZE || (e = img_check(b, n))) { printf("refused: %s\n", n > SLOT_SIZE ? "size" : e); return 1; }
	int w = slot_write(b, n); if (w || flash_read(SLOT_OFF, &h, 64) || img_check_hdr(&h) || slot_load(d, LOAD_MAX - h.load, &h)) { puts("write/load failed"); return 1; }
	if (memcmp(d, b + 64, h.len)) { puts("payload differs"); return 1; }
	int out = memcmp(fl, o, STATE_OFF) || memcmp(fl + 0x3e6000, o + 0x3e6000, 0x400000 - 0x3e6000);
	int root = !memcmp(fl + 0x1fa000, "hsqs", 4); printf("accepted, written, reloaded; settings and TP-Link areas %s; rootfs at its partition: %s\n", out ? "CHANGED" : "unchanged", root ? "yes" : "NO"); return out || !root; }
