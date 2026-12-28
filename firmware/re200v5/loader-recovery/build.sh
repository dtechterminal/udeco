#!/bin/sh
set -e
. "$(dirname "$0")/../scripts/env.sh"; cd "$S/loader-recovery"; P=mipsel-openwrt-linux-
${P}gcc -march=24kc -EL -Os -ffreestanding -fno-builtin -fno-pic -mno-abicalls -G0 -msoft-float -fno-stack-protector -fno-asynchronous-unwind-tables -Wall -Wextra -nostdlib -Wl,-T,ld.lds -Wl,--build-id=none -o ../out/loader.elf start.S hw.c core.c lzma.c -lgcc
${P}objcopy -O binary ../out/loader.elf ../out/loader.bin; ${P}size ../out/loader.elf; ls -l ../out/loader.bin
