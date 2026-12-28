/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Entered by the recovery loader with the caches written back and interrupts off. */
	.set noreorder
	.section .text.start, "ax"
	.globl _start
_start:
	la	$29, 0x80eff000
	la	$8, __bss_start
	la	$9, _end
1:	sw	$0, 0($8)
	addiu	$8, $8, 4
	sltu	$10, $8, $9
	bnez	$10, 1b
	nop
	la	$25, main
	jalr	$25
	nop
2:	b	2b
	nop
