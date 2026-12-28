# SPDX-License-Identifier: ISC
# fw5.py PATCH RAM KIND OUT: the 5 GHz firmware package read by hw5_hw.c. KIND 2 = access point pair (mt7663pr2h_rebb + n9_rebb), 3 = client offload pair (mt7663pr2h + n9_v3)
import struct,sys,zlib
f=[open(x,'rb').read() for x in sys.argv[1:3]]
assert f[0][16:20]==b'7663' and f[1][-29:-25]==b'7663','not MT7663 firmware'
h=struct.pack('<7I',0x36363735,int(sys.argv[3]),*map(len,f),*map(zlib.crc32,f),0)
open(sys.argv[4],'wb').write(h+struct.pack('<I',zlib.crc32(h))+f[0]+f[1])
