OUTPUT_ARCH(mips)
ENTRY(_start)
SECTIONS {
	. = 0x80f00000;
	.text : { *(.text.start) *(.text*) *(.rodata*) }
	. = ALIGN(16);
	.data : { *(.data*) *(.sdata*) }
	. = ALIGN(16);
	__image_end = .;
	__bss_start = .;
	.bss (NOLOAD) : { *(.sbss*) *(.bss*) *(COMMON) . = ALIGN(16); }
	_end = .;
	/DISCARD/ : { *(.reginfo) *(.MIPS*) *(.comment) *(.pdr) *(.gnu*) *(.note*) }
}
