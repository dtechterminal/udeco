/* SPDX-License-Identifier: GPL-2.0-or-later */
/* TP-Link's bootloader unpacks this to 0x80001000 and jumps to the first byte, as it does with the stock program.
 * It is linked high, so it first copies itself out of the way of whatever it will start. */
	.set noreorder
	.section .text.start
	.globl _start
_start:	lui	$8, 0x1000		/* CU0, interrupts off, no exception level */
	mtc0	$8, $12
	mtc0	$0, $13
	ehb
	/* watchdog, 60 s: a hang anywhere in here ends in a reset */
	lui	$8, 0xb000
	sw	$0, 0x120($8)
	lui	$9, 1000
	sw	$9, 0x120($8)
	li	$10, 60000
	sw	$10, 0x124($8)
	ori	$9, $9, 0x80
	sw	$9, 0x120($8)
	li	$10, 0x200
	sw	$10, 0x100($8)
	/* Copy through the cache, before any flush. Seen on the unit: RAM at 0x2b20-0x2fff still holds the bootloader's early
	 * stack after an index flush, while the cached view has the program. So read what the CPU sees, push the copy out line by
	 * line, and only then empty the caches. */
	lui	$8, 0x8000
	ori	$8, $8, 0x1000
	la	$9, _start
	la	$10, __image_end
1:	lw	$11, 0($8)
	sw	$11, 0($9)
	addiu	$9, $9, 4
	sltu	$11, $9, $10
	bnez	$11, 1b
	addiu	$8, $8, 4
	la	$9, _start
4:	cache	0x15, 0($9)		/* D: hit, write back and invalidate */
	addiu	$9, $9, 32
	sltu	$11, $9, $10
	bnez	$11, 4b
	nop
	sync
	lui	$13, 0x8000
	ori	$14, $13, 0xffe0
7:	cache	1, 0($13)		/* D: by index, write back and invalidate */
	bne	$13, $14, 7b
	addiu	$13, $13, 32
	sync
	lui	$13, 0x8000
5:	cache	0, 0($13)		/* I: by index, invalidate */
	bne	$13, $14, 5b
	addiu	$13, $13, 32
	ehb
	la	$29, 0x80ff0000
	la	$8, __bss_start
	la	$9, _end
2:	sltu	$10, $8, $9
	beqz	$10, 3f
	nop
	sw	$0, 0($8)
	b	2b
	addiu	$8, $8, 4
3:	la	$25, main
	jalr.hb	$25
	nop
6:	b	6b
	nop
