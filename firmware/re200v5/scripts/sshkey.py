#!/usr/bin/env python3
"""os/sshkey.inc: this builder's own RSA host key, made once and kept in out/ssh.key (mode 600)"""
import os, secrets, sys
def prime(bits):
    while True:
        p = secrets.randbits(bits) | 3 << (bits - 2) | 1
        if p % 65537 == 1 or any(p % q == 0 for q in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)): continue
        d, s = p - 1, 0
        while d % 2 == 0: d //= 2; s += 1
        for _ in range(30):
            x = pow(secrets.randbelow(p - 3) + 2, d, p)
            if x in (1, p - 1): continue
            for _ in range(s - 1):
                x = x * x % p
                if x == p - 1: break
            else: break
        else: return p
key, inc = sys.argv[1:]
if not os.path.exists(key):
    p, q = prime(1024), prime(1024); fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, f'{p:x} {q:x}\n'.encode()); os.close(fd)
p, q = (int(x, 16) for x in open(key).read().split()); n = p * q; d = pow(65537, -1, (p - 1) * (q - 1)); assert n.bit_length() == 2048
arr = lambda name, v: f'static const u32 {name}[64] = {{ ' + ', '.join(f'0x{v >> 32 * i & 0xffffffff:x}' for i in range(64)) + ' };\n'
fd = os.open(inc, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, (arr('RN', n) + arr('RD', d) + arr('RR', pow(2, 4096, n)) + f'static const u32 RI = 0x{-pow(n, -1, 1 << 32) & 0xffffffff:x};\n').encode())
