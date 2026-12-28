#!/bin/sh
# single-program image for the recovery loader: out/udeco-os.bin
# FW5: 5 GHz firmware put behind the program: client (default: Linux's "offload" pair, whose commands the upper half speaks), ap or none. HW5_LEVEL=1 or 2 stops the 5 GHz start early (hw5_hw.h)
set -e; BENCH=${BENCH--DBENCH} FW5=${FW5-client} FWDIR=${FWDIR:-$(cd "$(dirname "$0")/.." && pwd)/fw}
. "$(dirname "$0")/../scripts/env.sh"; cd "$S/os"; P=mipsel-openwrt-linux-; O=../out
python3 -I ../scripts/mkpage.py page.html page.inc; python3 -I ../scripts/sshkey.py $O/ssh.key sshkey.inc
# PUBLIC=1: no builder key, updates only with the password of the web page or through the recovery loader
UK=; if [ -z "$PUBLIC" ]; then
[ -s $O/update.key ] || (umask 077; python3 -I -c "import os;print(os.urandom(20).hex())" > $O/update.key)
UK=$(python3 -I -c "print(','.join(str(b) for b in bytes.fromhex(open('$O/update.key').read())))")
fi
${P}gcc ${OPT:--march=24kc -O2} -EL -ffreestanding -fno-builtin -fno-pic -mno-abicalls -G0 -msoft-float -fno-stack-protector -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections -Wall -Wextra -Wno-unused-function -Wno-misleading-indentation -Wno-format-truncation $BENCH ${ACCEL:+-DACCEL=$ACCEL} ${HW5_LEVEL:+-DHW5_LEVEL=$HW5_LEVEL} ${UK:+"-DUPDKEY=$UK"} -DBUILD="\"${BUILD:-$(date +%d%b-%H%M)}\"" -nostdlib -static -no-pie -Wl,--gc-sections -Wl,-T,ld.lds -Wl,--build-id=none -Wl,-Map,$O/udeco-os.map -o $O/udeco-os.elf start.S main.c record.c app.c net.c watch.c mat.c web.c ap.c band.c sae.c ssh.c tkip.c wifi2.c wifi5.c hw5_hw.c wlan.c accel.c bench.c ../agent/proto.c -Wl,--start-group -lc -lgcc -Wl,--end-group
${P}objcopy -O binary $O/udeco-os.elf $O/udeco-os.raw; ${P}size $O/udeco-os.elf
rm -f $O/fw5.pak; case $FW5 in ap) python3 -I fw5.py $FWDIR/mt7663pr2h_rebb.bin $FWDIR/mt7663_n9_rebb.bin 2 $O/fw5.pak;; client) python3 -I fw5.py $FWDIR/mt7663pr2h.bin $FWDIR/mt7663_n9_v3.bin 3 $O/fw5.pak;; esac
python3 -I - $O/udeco-os.raw $O/udeco-os.bin $(${P}nm $O/udeco-os.elf | sed -n 's/ . __image_end$//p') $O/fw5.pak <<'P'
import os,struct,sys,zlib
d=open(sys.argv[1],'rb').read(); d+=b'\0'*(-len(d)%16); assert len(d)==int(sys.argv[3],16)-0x80100000,'image end'
if os.path.exists(sys.argv[4]): d+=open(sys.argv[4],'rb').read()
d+=b'\0'*(-len(d)%4); assert len(d)+64<=0x3e6000-0x12000,'too big for the flash'
h=struct.pack('<I16s5I20x',0x35454455,b're200v5',0x80100000,0x80100000,len(d),zlib.crc32(d),3); h+=struct.pack('<I',zlib.crc32(h))
open(sys.argv[2],'wb').write(h+d); print('udeco-os.bin',len(h+d))
P
