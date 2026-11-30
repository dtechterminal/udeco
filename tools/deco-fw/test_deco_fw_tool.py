# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests of deco_fw_tool.py on a small synthetic image (built here: no
TP-Link data in the repository). Run from the repository root:

    python3 -I -m unittest discover -s tools/deco-fw -p 'test_*.py'

With DECO_STOCK_BIN set to the stock X20 1.3.0 .bin, the stock tests also
run: fixcrc(stock) is byte-identical, and extract then build passes verify.
"""

import binascii
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import deco_fw_tool as t

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "deco_fw_tool.py")

PEB = 8192
VID_OFF = 2048
DATA_OFF = 4096
LEB = PEB - DATA_OFF
SQ_PEBS = 8
GEO = t.Geometry(jffs2_start=0x200, ubi_start=0x600, peb_size=PEB, peb_count=2 + SQ_PEBS,
                 wfi_crc_off=0x600 + (2 + SQ_PEBS) * PEB)
TAIL = b"WFI-METADATA-TAIL" + bytes(range(47))


def crc(b):
    return (binascii.crc32(bytes(b)) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def ec_hdr(ec=7):
    h = bytearray(64)
    h[:4] = b"UBI#"
    h[4] = 1
    struct.pack_into(">QIII", h, 8, ec, VID_OFF, DATA_OFF, 0x4E15)
    struct.pack_into(">I", h, 60, crc(h[:60]))
    return bytes(h)


def vid_hdr(vol_type, vol_id, lnum, data_size=0, used_ebs=0, compat=0, sqnum=1):
    h = bytearray(64)
    h[:4] = b"UBI!"
    h[4] = 1
    h[5] = vol_type
    h[7] = compat
    struct.pack_into(">II", h, 8, vol_id, lnum)
    struct.pack_into(">III", h, 0x14, data_size, used_ebs, 0)
    struct.pack_into(">Q", h, 0x28, sqnum)
    return h


def fake_sqfs(size, block_size=4096, comp=4, flags=0x00C0):
    """A blob with a squashfs superblock's fields that the tool reads
    (flags: the X20 stock image's, 0x00c0, unless a test wants others)."""
    b = bytearray(os.urandom(size))
    b[:4] = b"hsqs"
    struct.pack_into("<I", b, 12, block_size)
    struct.pack_into("<H", b, 20, comp)
    struct.pack_into("<H", b, 24, flags)
    struct.pack_into("<Q", b, 40, size)
    return bytes(b)


def make_image(sqfs, vol_type=t.VID_STATIC, vtbl_type=2):
    """A whole image in GEO: header, bootfs, 2 layout PEBs, SQ_PEBS PEBs of
    vol 0 holding sqfs (vol_type static or dynamic), WFI CRC and tail."""
    fw = bytearray(GEO.wfi_crc_off + 4 + len(TAIL))
    struct.pack_into(">I", fw, 0, len(fw))
    fw[0x14:GEO.jffs2_start] = bytes((i * 7) & 0xFF for i in range(0x14, GEO.jffs2_start))
    fw[GEO.jffs2_start:GEO.ubi_start] = os.urandom(GEO.ubi_start - GEO.jffs2_start)
    # volume table: vol 0, SQ_PEBS reserved
    slots = LEB // 172
    vt = bytearray()
    for r in range(slots):
        rec = bytearray(172)
        if r == 0:
            name = b"rootfs_squashfs"
            struct.pack_into(">IIIBBH", rec, 0, SQ_PEBS, 1, 0, vtbl_type, 0, len(name))
            rec[16:16 + len(name)] = name
        struct.pack_into(">I", rec, 168, crc(rec[:168]))
        vt += rec
    for i in range(GEO.peb_count):
        o = GEO.ubi_start + i * PEB
        fw[o:o + PEB] = b"\xff" * PEB
        fw[o:o + 64] = ec_hdr()
    for lnum in (0, 1):
        o = GEO.ubi_start + lnum * PEB
        fw[o + VID_OFF:o + VID_OFF + 64] = vid_hdr(t.VID_DYNAMIC, t.LAYOUT_VOL_ID, lnum, compat=5)
        fw[o + DATA_OFF:o + DATA_OFF + len(vt)] = vt
    used = (len(sqfs) + LEB - 1) // LEB
    assert used <= SQ_PEBS
    for lnum in range(SQ_PEBS):
        o = GEO.ubi_start + (2 + lnum) * PEB
        chunk = sqfs[lnum * LEB:(lnum + 1) * LEB] if lnum < used else b""
        if vol_type == t.VID_STATIC:
            if lnum >= used:
                continue  # stock-like: only the LEBs it uses
            v = vid_hdr(vol_type, 0, lnum, len(chunk), used)
        else:
            v = vid_hdr(vol_type, 0, lnum)
        fw[o + VID_OFF:o + VID_OFF + 64] = v
        fw[o + DATA_OFF:o + DATA_OFF + len(chunk)] = chunk
    fw[GEO.wfi_crc_off + 4:] = TAIL
    quiet(t.fix_all, fw, GEO)
    return fw


def slurp(path):
    with open(path, "rb") as f:
        return f.read()


def quiet(f, *a, **kw):
    """Run f with stdout to /dev/null (the tool prints its progress)."""
    with open(os.devnull, "w") as null:
        old = sys.stdout
        sys.stdout = null
        try:
            return f(*a, **kw)
        finally:
            sys.stdout = old


def vids(fw):
    out = {}
    for i in range(GEO.peb_count):
        v = t.vid_header(fw, GEO, i, VID_OFF)
        if v is not None and v["vol_id"] == 0:
            out[v["lnum"]] = (i, v)
    return out


class Synthetic(unittest.TestCase):
    def setUp(self):
        # full LEBs but the last: 7 LEBs used of 8, like stock's 175/175
        self.sqfs = fake_sqfs(SQ_PEBS * LEB - 1000)
        self.stock = make_image(self.sqfs)
        self.assertEqual(t.check_ubi(self.stock, GEO), [])
        self.assertEqual(t.verify_fw(self.stock, self.stock, GEO), [])

    def test_fixcrc_is_identity_on_a_correct_image(self):
        fw = bytearray(self.stock)
        quiet(t.fix_all, fw, GEO)
        self.assertEqual(fw, self.stock)

    def test_extract_follows_the_vid_lnum_not_the_peb_order(self):
        self.assertEqual(t.extract_squashfs_blob(self.stock, GEO), self.sqfs)
        # swap two PEBs: the blob must come out the same
        fw = bytearray(self.stock)
        a, b = GEO.ubi_start + 3 * PEB, GEO.ubi_start + 5 * PEB
        fw[a:a + PEB], fw[b:b + PEB] = bytes(fw[b:b + PEB]), bytes(fw[a:a + PEB])
        self.assertEqual(t.extract_squashfs_blob(fw, GEO), self.sqfs)

    def inject(self, new, layout):
        fw = bytearray(self.stock)
        used = quiet(t.inject_squashfs, fw, new, GEO, layout)
        quiet(t.fix_all, fw, GEO)
        return fw, used

    def test_squashfs_flags_must_match_stock(self):
        # NO_XATTRS (0x0200, mksquashfs -no-xattrs) where stock has an
        # xattr table: the owner's v4/v5 builds that never booted
        fw, _ = self.inject(fake_sqfs(3 * LEB + 10, flags=0x02C0), "pad")
        self.assertEqual(t.verify_fw(fw, self.stock, GEO),
                         ["squashfs flags 0x02c0, stock has 0x00c0"])

    def test_pad_keeps_every_stock_leb_mapped(self):
        new = fake_sqfs(3 * LEB + 10)
        fw, used = self.inject(new, "pad")
        self.assertEqual(used, SQ_PEBS)
        self.assertEqual(t.verify_fw(fw, self.stock, GEO), [])
        v = vids(fw)
        self.assertEqual(sorted(v), list(range(SQ_PEBS)))
        for lnum, (_i, h) in v.items():
            self.assertEqual(h["used_ebs"], SQ_PEBS)
            self.assertEqual(h["vol_type"], t.VID_STATIC)
        # the same data_size per LEB as stock (stock's last LEB too)
        for lnum, (_i, h) in vids(self.stock).items():
            self.assertEqual(v[lnum][1]["data_size"], h["data_size"])
        self.assertEqual(t.extract_squashfs_blob(fw, GEO), new)

    def test_pad_grows_the_last_leb_when_the_new_one_is_bigger(self):
        new = fake_sqfs(SQ_PEBS * LEB - 10)
        fw, _ = self.inject(new, "pad")
        self.assertEqual(t.verify_fw(fw, self.stock, GEO), [])
        self.assertEqual(vids(fw)[SQ_PEBS - 1][1]["data_size"], LEB - 10)

    def test_unmap_frees_the_unused_pebs_as_ubi_wants(self):
        new = fake_sqfs(3 * LEB + 10)
        fw, used = self.inject(new, "unmap")
        self.assertEqual(used, 4)
        self.assertEqual(t.verify_fw(fw, self.stock, GEO), [])
        v = vids(fw)
        self.assertEqual(sorted(v), [0, 1, 2, 3])
        for lnum, (_i, h) in v.items():
            self.assertEqual(h["used_ebs"], 4, f"LEB {lnum}")
            self.assertEqual(h["data_size"], LEB if lnum < 3 else 10)
        mapped = {i for i, _ in v.values()}
        for i in range(2, GEO.peb_count):
            if i in mapped:
                continue
            o = GEO.ubi_start + i * PEB
            self.assertEqual(fw[o:o + 64], self.stock[o:o + 64], "EC header kept")
            self.assertEqual(set(fw[o + 64:o + PEB]) - {0xFF}, set(), f"PEB {i} erased past the EC header")
            self.assertIsNotNone(t.ec_header(fw, GEO, i))
        self.assertEqual(t.extract_squashfs_blob(fw, GEO), new)

    def test_the_old_tool_layout_is_rejected(self):
        # the gist's first version: used_ebs left at the stock count, data_size
        # 0 in the LEBs past the new end; UBI refuses both
        new = fake_sqfs(3 * LEB + 10)
        fw = bytearray(self.stock)
        for lnum, (i, _h) in vids(fw).items():
            o = GEO.ubi_start + i * PEB
            d = o + DATA_OFF
            chunk = new[lnum * LEB:(lnum + 1) * LEB]
            fw[d:d + LEB] = chunk + b"\x00" * (LEB - len(chunk))
            struct.pack_into(">I", fw, o + VID_OFF + t.VID_DATA_SIZE, len(chunk))
        quiet(t.fix_all, fw, GEO)
        errs = t.check_ubi(fw, GEO)
        self.assertTrue(any("data_size 0" in e for e in errs), errs)
        self.assertTrue(any("data_size" in e and "below the last LEB" in e for e in errs), errs)

    def test_check_ubi_catches_what_attach_refuses(self):
        def broken(mut):
            fw = bytearray(self.stock)
            mut(fw)
            quiet(t.fix_all, fw, GEO)
            return t.check_ubi(fw, GEO)

        i0 = vids(self.stock)[2][0]
        vo = GEO.ubi_start + i0 * PEB + VID_OFF
        # one VID header with another used_ebs
        errs = broken(lambda fw: struct.pack_into(">I", fw, vo + t.VID_USED_EBS, SQ_PEBS - 1))
        self.assertTrue(any("used_ebs" in e for e in errs), errs)
        # a missing LEB of a static volume
        def drop(fw):
            fw[vo:vo + 64] = b"\xff" * 64
            fw[vo + 64:GEO.ubi_start + (i0 + 1) * PEB] = b"\xff" * (PEB - VID_OFF - 64)
        errs = broken(drop)
        self.assertTrue(any("misses LEBs [2]" in e for e in errs), errs)
        # a free PEB with stale data
        def stale(fw):
            drop(fw)
            fw[vo + 100] = 0
        errs = broken(stale)
        self.assertTrue(any("not all 0xFF" in e for e in errs), errs)
        # a bad data CRC (fix_all would repair it: break it afterwards)
        fw = bytearray(self.stock)
        fw[GEO.ubi_start + i0 * PEB + DATA_OFF] ^= 1
        self.assertTrue(any("data_crc" in e for e in t.check_ubi(fw, GEO)))
        # a bad EC header CRC
        fw = bytearray(self.stock)
        fw[GEO.ubi_start + i0 * PEB + 8] ^= 1
        self.assertTrue(any("EC header CRC" in e for e in t.check_ubi(fw, GEO)))

    def test_too_big_is_refused(self):
        fw = bytearray(self.stock)
        with self.assertRaises(t.FwError):
            quiet(t.inject_squashfs, fw, fake_sqfs(SQ_PEBS * LEB + 1), GEO, "pad")

    def test_verify_catches_framing_damage(self):
        def errs(mut, fix=True):
            fw = bytearray(self.stock)
            mut(fw)
            if fix:
                quiet(t.fix_all, fw, GEO)
            return t.verify_fw(fw, self.stock, GEO)

        self.assertTrue(any("bootfs" in e for e in errs(lambda fw: fw.__setitem__(GEO.jffs2_start + 5, 1))))
        self.assertTrue(any("MD5" in e for e in errs(lambda fw: fw.__setitem__(4, fw[4] ^ 1), fix=False)))
        self.assertTrue(any("WFI CRC" in e for e in errs(lambda fw: fw.__setitem__(GEO.wfi_crc_off, fw[GEO.wfi_crc_off] ^ 1), fix=False)))
        self.assertTrue(any("RSA" in e for e in errs(lambda fw: fw.__setitem__(0x140, 1))))
        self.assertTrue(any("EC header changed" in e for e in errs(lambda fw: fw.__setitem__(GEO.ubi_start + 3 * PEB + 8, 9))))
        self.assertTrue(any("WFI tag" in e for e in errs(lambda fw: fw.__setitem__(len(fw) - 1, 0))))
        self.assertTrue(any("size" in e for e in t.verify_fw(self.stock + b"x", self.stock, GEO)))

    def test_dynamic_volume_keeps_zero_fields(self):
        sq = fake_sqfs(5 * LEB)
        stock = make_image(sq, vol_type=t.VID_DYNAMIC, vtbl_type=1)
        self.assertEqual(t.check_ubi(stock, GEO), [])
        fw = bytearray(stock)
        quiet(t.inject_squashfs, fw, fake_sqfs(2 * LEB + 3), GEO, "pad")
        quiet(t.fix_all, fw, GEO)
        self.assertEqual(t.verify_fw(fw, stock, GEO), [])
        for _lnum, (_i, h) in vids(fw).items():
            self.assertEqual((h["data_size"], h["used_ebs"], h["data_crc"]), (0, 0, 0))


@unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"), "squashfs-tools not installed")
class SquashfsRoundTrip(unittest.TestCase):
    def test_build_and_extract(self):
        with tempfile.TemporaryDirectory() as d:
            root = os.path.join(d, "root")
            os.makedirs(os.path.join(root, "etc", "init.d"))
            with open(os.path.join(root, "etc", "init.d", "udeco"), "w") as f:
                f.write("#!/bin/sh\n")
            os.symlink("../init.d/udeco", os.path.join(root, "etc", "S90udeco"))
            # the template: a real squashfs of another tree, block size 4096
            tmpl = os.path.join(d, "tmpl")
            os.makedirs(tmpl)
            with open(os.path.join(tmpl, "x"), "w") as f:
                f.write("stock\n")
            sq = os.path.join(d, "t.sqfs")
            subprocess.run(["mksquashfs", tmpl, sq, "-noappend", "-comp", "xz", "-b", "4096",
                            "-all-root", "-xattrs-exclude", ".*", "-quiet"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            stock = make_image(slurp(sq))
            fw = quiet(t.build_image, stock, root, "pad", geo=GEO)
            self.assertEqual(t.verify_fw(fw, stock, GEO), [])
            blob = t.extract_squashfs_blob(fw, GEO)
            out = os.path.join(d, "out.sqfs")
            with open(out, "wb") as f:
                f.write(blob)
            un = os.path.join(d, "un")
            subprocess.run(["unsquashfs", "-no-xattrs", "-d", un, out], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.assertEqual(slurp(os.path.join(un, "etc", "init.d", "udeco")), b"#!/bin/sh\n")
            self.assertEqual(os.readlink(os.path.join(un, "etc", "S90udeco")), "../init.d/udeco")


def tiny_elf(needed):
    """A 32-bit little-endian ARM ELF with a PT_DYNAMIC naming needed."""
    strtab = b"\x00" + b"".join(n.encode() + b"\x00" for n in needed)
    offs, o = [], 1
    for n in needed:
        offs.append(o)
        o += len(n) + 1
    ehdr, phdr = 52, 32
    dyn_off = ehdr + 2 * phdr
    dyn = b"".join(struct.pack("<iI", 1, x) for x in offs)
    str_off = dyn_off + len(dyn) + 2 * 8 + 8
    dyn += struct.pack("<iI", 5, str_off) + struct.pack("<iI", 0, 0)
    body_end = str_off + len(strtab)
    eh = bytearray(ehdr)
    eh[:4] = b"\x7fELF"
    eh[4], eh[5], eh[6] = 1, 1, 1
    struct.pack_into("<HHIIIIIHHHHHH", eh, 16, 2, 40, 1, 0, ehdr, 0, 0, ehdr, phdr, 2, 0, 0, 0)
    ph_load = struct.pack("<IIIIIIII", 1, 0, 0, 0, body_end, body_end, 5, 4096)
    ph_dyn = struct.pack("<IIIIIIII", 2, dyn_off, dyn_off, dyn_off, len(dyn), len(dyn), 6, 4)
    img = bytes(eh) + ph_load + ph_dyn + dyn
    img += b"\x00" * (str_off - len(img)) + strtab
    return img


class ElfDeps(unittest.TestCase):
    def test_needed_and_broken(self):
        with tempfile.TemporaryDirectory() as d:
            for tree in ("stock", "new"):
                os.makedirs(os.path.join(d, tree, "lib"))
                os.makedirs(os.path.join(d, tree, "usr", "sbin"))
                with open(os.path.join(d, tree, "usr", "sbin", "daemon"), "wb") as f:
                    f.write(tiny_elf(["libfoo.so.1", "libc.so.0"]))
                for lib in ("libc.so.0", "libfoo.so.1", "libunused.so"):
                    if tree == "new" and lib == "libfoo.so.1":
                        continue
                    with open(os.path.join(d, tree, "lib", lib), "wb") as f:
                        f.write(tiny_elf([]))
            self.assertEqual(t.elf_needed(os.path.join(d, "stock", "usr", "sbin", "daemon")),
                             ["libfoo.so.1", "libc.so.0"])
            self.assertEqual(t.broken_libs(os.path.join(d, "stock"), os.path.join(d, "stock")), {})
            self.assertEqual(t.broken_libs(os.path.join(d, "stock"), os.path.join(d, "new")),
                             {os.path.join("usr", "sbin", "daemon"): ["libfoo.so.1"]})
            self.assertIsNone(t.elf_needed(os.path.join(d, "stock")))  # a directory

    def test_prune_links(self):
        with tempfile.TemporaryDirectory() as d:
            for tree in ("stock", "new"):
                os.makedirs(os.path.join(d, tree, "usr", "bin"))
                os.makedirs(os.path.join(d, tree, "usr", "sbin"))
                os.symlink("../sbin/dropbear", os.path.join(d, tree, "usr", "bin", "scp"))
                os.symlink("/usr/sbin/never", os.path.join(d, tree, "usr", "bin", "stale"))
                os.symlink("/usr/sbin/kept", os.path.join(d, tree, "usr", "bin", "abs"))
                open(os.path.join(d, tree, "usr", "sbin", "kept"), "w").close()
            open(os.path.join(d, "stock", "usr", "sbin", "dropbear"), "w").close()
            gone = t.prune_links(os.path.join(d, "stock"), os.path.join(d, "new"))
            self.assertEqual(gone, [os.path.join("usr", "bin", "scp")])
            # a link that dangled in stock already stays as it was
            self.assertTrue(os.path.islink(os.path.join(d, "new", "usr", "bin", "stale")))
            self.assertTrue(os.path.islink(os.path.join(d, "new", "usr", "bin", "abs")))


STOCK = os.environ.get("DECO_STOCK_BIN")


@unittest.skipUnless(STOCK, "DECO_STOCK_BIN not set (the stock X20 1.3.0 .bin)")
class Stock(unittest.TestCase):
    PIN = "178428670fd265ee737489915ce2ff867e393e8a422d32d2dbf84e316ea9220c"

    @classmethod
    def setUpClass(cls):
        cls.stock = t.read_fw(STOCK)
        if hashlib.sha256(cls.stock).hexdigest() != cls.PIN:
            raise unittest.SkipTest(f"{STOCK} is not the pinned stock image")

    def test_fixcrc_is_byte_identical(self):
        fw = bytearray(self.stock)
        quiet(t.fix_all, fw)
        self.assertEqual(hashlib.sha256(fw).hexdigest(), self.PIN)
        self.assertEqual(t.verify_fw(fw, self.stock), [])

    def test_the_squashfs_volume_is_static(self):
        self.assertEqual(t.vtbl(self.stock, t.X20)[0]["vol_type"], t.VID_STATIC)
        self.assertEqual(t.check_ubi(self.stock), [])

    @unittest.skipUnless(shutil.which("mksquashfs") and shutil.which("unsquashfs"), "squashfs-tools not installed")
    def test_extract_build_round_trip(self):
        work = os.environ.get("DECO_WORK") or None  # a case-sensitive directory, on macOS
        with tempfile.TemporaryDirectory(dir=work) as d:
            # the stock rootfs has xt_DSCP.ko and xt_dscp.ko
            open(os.path.join(d, "case"), "w").close()
            if os.path.exists(os.path.join(d, "CASE")):
                self.skipTest(f"{d} is case-insensitive: set DECO_WORK to a case-sensitive directory")
            os.unlink(os.path.join(d, "case"))
            r = subprocess.run([sys.executable, "-I", TOOL, "extract", STOCK, d],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)
            for layout in ("pad", "unmap"):
                out = os.path.join(d, f"out-{layout}.bin")
                r = subprocess.run([sys.executable, "-I", TOOL, "build", "--layout", layout, STOCK,
                                    os.path.join(d, "rootfs"), out],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)
                r = subprocess.run([sys.executable, "-I", TOOL, "verify", STOCK, out],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(r.returncode, 0, r.stdout)


class Cli(unittest.TestCase):
    def test_verify_fails_with_a_message(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "a.bin"), os.path.join(d, "b.bin")
            with open(a, "wb") as f:
                f.write(b"\x00" * 64)
            with open(b, "wb") as f:
                f.write(b"\x00" * 65)
            r = subprocess.run([sys.executable, "-I", TOOL, "verify", a, b],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("size mismatch", r.stdout)


if __name__ == "__main__":
    unittest.main()
