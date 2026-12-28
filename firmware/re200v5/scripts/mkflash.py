#!/usr/bin/env python3
# mkflash.py 1-tplink-plus-recovery.bin udeco-os.bin OUTDIR : one file that turns a TP-Link RE200 v5 into udeco
#   udeco-re200v5-factory.bin  TP-Link's web page (1.0.x firmware)      udeco-re200v5-serial.img  bootloader menu option 2 (the same without 20 bytes)
#   udeco-re200v5-update.bin   recovery loader over TFTP, or scripts/netup.sh
# The loader comes out of the first file, byte for byte the one that has been running. TP-Link's updater writes as much as the header
# declares, so the length must be the whole file. Version 1.0.99: 1.0.50 refuses what is older than itself (and than 1.0.10), 1.0.4 looks at 1.0 only. The inner MD5 is right in the file and wrong as soon as the loader writes its boot log;
# the unit's bootloader (function at flash 0x8764) looks only at "IMG0" and the kernel's offset and length.
import hashlib,struct,sys,zlib
SALT=bytes.fromhex('cc9628ee8dfb21bb3def6cb59f774c7c');md5=lambda b:hashlib.md5(b).digest()
w=open(sys.argv[1],'rb').read();u=open(sys.argv[2],'rb').read();out=sys.argv[3]
LOG,SLOT,OURS,MB,END=0x4000,0x5000,0x3e80,0x3f70,0x3e6000-0xd000
h=struct.unpack('<I16s10I',u[:60])
assert h[0]==0x35454455 and h[1].rstrip(b'\0')==b're200v5' and h[4]==len(u)-64 and zlib.crc32(u[64:])==h[5] and zlib.crc32(u[:60])==struct.unpack('<I',u[60:64])[0],'not a good udeco image'
i=bytearray(w[0x14:0x14+LOG]+b'\xff'*(SLOT-LOG)+u);i+=b'\xff'*(-len(i)%4096)
assert i[:4]==b'IMG0' and i[0x14]==0 and SLOT+len(u)<=END,'layout'
b=bytearray(i[OURS:OURS+0x80]);struct.pack_into('>I',b,4,len(i));b[0x10:0x14]=bytes.fromhex('5a010063');so,sl,mo,ml=[struct.unpack_from('>I',b,x)[0] for x in(0x60,0x64,0x70,0x74)]
assert (mo,ml)==(MB,16) and not any(i[so:so+sl])
i[:0x80]=b;i[OURS:OURS+0x80]=b          # same header in both places: the loader never has to rewrite the first sector
i[MB:MB+16]=bytes(16);i[MB:MB+16]=md5(i)
open(out+'/udeco-re200v5-factory.bin','wb').write(w[:4]+md5(w[:4]+SALT+bytes(i))+bytes(i))
open(out+'/udeco-re200v5-serial.img','wb').write(i);open(out+'/udeco-re200v5-update.bin','wb').write(u)
print('factory',20+len(i),'serial',len(i),'update',len(u))
