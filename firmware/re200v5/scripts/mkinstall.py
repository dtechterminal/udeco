#!/usr/bin/env python3
# mkinstall.py loader.bin stock-2021-fw.bin outdir : first-install file for TP-Link's web page + back-to-stock file for the loader
# Layout is relative to flash 0xd000 (= file offset 0x14). TP-Link's kernel and file system stay byte for byte where they were.
import hashlib,lzma,struct,sys,zlib
L=open(sys.argv[1],'rb').read();fw=open(sys.argv[2],'rb').read();out=sys.argv[3]
assert hashlib.sha256(fw).hexdigest()=='ad1743f5001abf10047603d4a6389fced9c1b942e9de20f50981d19e84ea4282','needs the 2021-04-08 RE200 v5 file'
SALT=bytes.fromhex('cc9628ee8dfb21bb3def6cb59f774c7c')
md5=lambda b:hashlib.md5(b).digest()

def lz(d):
    """LZMA-alone like TP-Link's own: real size in the header, no end marker, the encoder's normal 5-byte flush, no padding."""
    import ctypes as C
    X=C.CDLL('liblzma.so.5')
    class Opt(C.Structure): _fields_=[('dict_size',C.c_uint32),('preset_dict',C.c_void_p),('preset_dict_size',C.c_uint32),('lc',C.c_uint32),('lp',C.c_uint32),('pb',C.c_uint32),('mode',C.c_int),('nice_len',C.c_uint32),('mf',C.c_int),('depth',C.c_uint32),('ext_flags',C.c_uint32),('ext_size_low',C.c_uint32),('ext_size_high',C.c_uint32),('r',C.c_uint32*8),('p',C.c_void_p*4)]
    class Flt(C.Structure): _fields_=[('id',C.c_uint64),('options',C.c_void_p)]
    o=Opt();C.memset(C.byref(o),0,C.sizeof(o));assert not X.lzma_lzma_preset(C.byref(o),C.c_uint32(9))
    o.dict_size=1<<23;o.lc=o.lp=o.pb=2;o.ext_flags=0;o.ext_size_low=len(d);o.ext_size_high=0
    f=(Flt*2)(Flt(0x4000000000000002,C.cast(C.byref(o),C.c_void_p)),Flt(0xffffffffffffffff,None))
    out=C.create_string_buffer(len(d)*2+100);pos=C.c_size_t(0)
    r=X.lzma_raw_buffer_encode(f,None,d,C.c_size_t(len(d)),out,C.byref(pos),C.c_size_t(len(out)));assert r==0,r
    s=b'\x6e'+struct.pack('<IQ',1<<23,len(d))+out.raw[:pos.value]
    D=lzma.LZMADecompressor(lzma.FORMAT_ALONE);assert D.decompress(s)==d and D.eof and not D.unused_data
    return s
img=bytearray(fw[0x14:]);N=len(img)
ko,kl,uo,ul=[struct.unpack_from('>I',img,o)[0] for o in(0x50,0x54,0x68,0x6c)]
assert (ko,uo,ul)==(0xc05c,0x80,0xbfda) and img[0x14]==0   # the unused ARM bootloader's space, and "do not write the bootloader"
raw=lzma.decompress(bytes(img[ko:ko+kl]),format=lzma.FORMAT_ALONE)
c=lz(L)
SIG,HA,HB,MB,LB,MA=0x3d80,0x3e00,0x3e80,0x3f70,0x3f80,0x3ff0
assert 0x80+len(c)<=SIG,'loader too big'
img[0x80:ko]=b'\xff'*(ko-0x80)
img[0x80:0x80+len(c)]=c
def hdr(**k):
    h=bytearray(fw[0x14:0x94])
    for o,v in k.items(): struct.pack_into('>I',h,int(o[1:],16),v)
    return bytes(h)
A=hdr(x50=0x80,x54=len(c),x68=0,x6c=0,x70=MA,x74=16)
B=hdr(x04=LB,x40=0,x44=0,x50=0x80,x54=len(c),x58=0,x5c=0,x60=SIG,x64=0x80,x68=0,x6c=0,x70=MB,x74=16)
img[SIG:SIG+0x80]=bytes(0x80);img[HA:HA+0x80]=A;img[HB:HB+0x80]=B
img[0x4000:0x5000]=b'\xff'*0x1000                         # boot log, empty
S=0x5000                                                   # slot, flash 0x12000
pay=bytes(img[S+64:]);assert len(pay)%4==0
h=struct.pack('<I16s10I',0x35454455,b're200v5',0x80001000,0x80001000,len(pay),zlib.crc32(pay),20210408,1,ko-S-64,kl,len(raw),0)
h+=struct.pack('<I',zlib.crc32(h));assert len(h)==64
img[S:S+64]=h
t=bytearray(img[:LB]);t[:0x80]=B;t[MB:MB+16]=bytes(16);img[MB:MB+16]=md5(t)
img[:0x80]=A;img[MA:MA+16]=bytes(16);m=md5(img);img[MA:MA+16]=m
assert len(img)==N and img[ko:]==fw[0x14+ko:]
w=fw[:4]+md5(fw[:4]+SALT+bytes(img))+bytes(img)
open(out+'/1-tplink-plus-recovery.bin','wb').write(w)
open(out+'/back-to-tplink.bin','wb').write(bytes(img[S:]))
print('loader',len(L),'packed',len(c),'free',SIG-0x80-len(c),'| web file',len(w),'| back-to-tplink',len(img)-S)
