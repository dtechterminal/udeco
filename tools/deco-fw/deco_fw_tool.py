#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
deco_fw_tool.py: the Deco X20 V2 firmware image tool (docs/deco/firmware-design.md).

Subcommands:
  extract <stock.bin> <outdir>              rootfs.sqfs and rootfs/ (unsquashfs)
  build   <stock.bin> <rootdir> <out.bin>   a flashable image from a rootfs tree
  fixcrc  <modified.bin> <out.bin>          recompute every checksum
  verify  <stock.bin> <built.bin>           the checks build runs, on any image
  elfdeps <stock-rootdir> <new-rootdir>     shared libraries a removal broke
  prune-links <stock-rootdir> <new-rootdir> remove the links a removal left dangling

The image is TP-Link's: a 4-byte size, a salted MD5, vendor data and the
Broadcom IVT/RSA block, a partition table, the JFFS2 bootfs (kernel and
DTB, never changed), the UBI rootfs (177 PEBs), then the Broadcom WFI CRC
and tag. CFE's recovery upload checks the MD5 and the WFI CRC only.

build:
  1. builds a squashfs from rootdir with the stock one's compressor and
     block size, every file owned by root, and an empty xattr table, as
     stock has (-xattrs-exclude '.*': no host xattr leaks in, and the
     superblock flags stay stock's 0x00c0; -no-xattrs would set
     NO_XATTRS, 0x0200, which earlier builds that never booted had);
  2. writes it into the squashfs volume's LEBs (vol_type read from the VID
     headers; the X20's is a static volume) and fixes every VID header the
     way Linux UBI checks it on attach (see inject_squashfs);
  3. recomputes each VID data_crc and hdr_crc, the WFI CRC and the MD5;
  4. runs verify against the stock image and writes nothing if it fails.

Requirements: Python 3.8+, mksquashfs/unsquashfs (squashfs-tools 4.4+).
"""

import argparse
import binascii
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

# --- TP-Link / Broadcom framing ---
TPLINK_MD5_SALT = bytes([
    0x7a, 0x2b, 0x15, 0xed, 0x9b, 0x98, 0x59, 0x6d,
    0xe5, 0x04, 0xab, 0x44, 0xac, 0x2a, 0x9f, 0x4e,
])
MD5_OFF = 4
MD5_LEN = 16
IVT_ZERO_START = 0x130  # RSA signature: zeroed for the MD5
IVT_ZERO_END = 0x1B0

# --- UBI on-flash format (drivers/mtd/ubi/ubi-media.h) ---
EC_MAGIC = b"UBI#"
VID_MAGIC = b"UBI!"
EC_HDR_SIZE = 64
VID_HDR_SIZE = 64
VID_DYNAMIC = 1
VID_STATIC = 2
LAYOUT_VOL_ID = 0x7FFFEFFF
INTERNAL_VOL_START = 0x7FFFEFFF - 4096
MAX_VOLUMES = 128
VTBL_REC_SIZE = 172
# VID header fields (offsets into the 64-byte header)
VID_VOL_TYPE = 5
VID_COPY_FLAG = 6
VID_COMPAT = 7
VID_VOL_ID = 8
VID_LNUM = 12
VID_DATA_SIZE = 0x14
VID_USED_EBS = 0x18
VID_DATA_PAD = 0x1C
VID_DATA_CRC = 0x20
VID_HDR_CRC = 0x3C


class Geometry:
    """Where the parts of an image are. X20 is the stock layout; the unit
    tests build small images with a geometry of their own."""

    def __init__(self, jffs2_start, ubi_start, peb_size, peb_count, wfi_crc_off):
        self.jffs2_start = jffs2_start
        self.ubi_start = ubi_start
        self.peb_size = peb_size
        self.peb_count = peb_count
        self.wfi_crc_off = wfi_crc_off
        if ubi_start + peb_count * peb_size != wfi_crc_off:
            raise ValueError("geometry: the UBI PEBs must end at the WFI CRC")


# Deco X20 V2 1.3.0 (and every X20 V2 image seen): bootfs 0x1814-0x341814,
# 177 PEBs of 128 KiB (2 layout + 175 squashfs), WFI CRC at 0x1961814.
X20 = Geometry(0x1814, 0x341814, 131072, 177, 0x1961814)


class FwError(Exception):
    pass


def crc32_ubi(data):
    """UBI's and Broadcom's CRC: zlib's crc32 complemented (init 0xFFFFFFFF,
    no final xor)."""
    return (binascii.crc32(bytes(data)) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def read_fw(path):
    with open(path, "rb") as f:
        return bytearray(f.read())


def write_fw(fw, path):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(fw)
    os.replace(tmp, path)
    print(f"  wrote {len(fw)} bytes to {path}")


# ------------------------------------------------------------------ UBI


def peb_off(geo, i):
    return geo.ubi_start + i * geo.peb_size


def ec_header(fw, geo, i):
    """The EC header of PEB i, or None when the PEB has none."""
    o = peb_off(geo, i)
    h = bytes(fw[o:o + EC_HDR_SIZE])
    if h[:4] != EC_MAGIC:
        return None
    return {
        "version": h[4],
        "ec": struct.unpack_from(">Q", h, 8)[0],
        "vid_hdr_offset": struct.unpack_from(">I", h, 16)[0],
        "data_offset": struct.unpack_from(">I", h, 20)[0],
        "image_seq": struct.unpack_from(">I", h, 24)[0],
        "hdr_crc": struct.unpack_from(">I", h, 60)[0],
        "crc_ok": crc32_ubi(h[:60]) == struct.unpack_from(">I", h, 60)[0],
    }


def offsets(fw, geo):
    """The VID header and data offsets in a PEB, from the EC headers (the
    same in every PEB of the image)."""
    seen = set()
    for i in range(geo.peb_count):
        ec = ec_header(fw, geo, i)
        if ec is not None:
            seen.add((ec["vid_hdr_offset"], ec["data_offset"]))
    if len(seen) != 1:
        raise FwError(f"UBI: EC headers disagree on the VID/data offsets: {sorted(seen)}")
    vid, data = seen.pop()
    if not (EC_HDR_SIZE <= vid and vid + VID_HDR_SIZE <= data < geo.peb_size):
        raise FwError(f"UBI: bad offsets vid={vid} data={data}")
    return vid, data


def vid_header(fw, geo, i, vid_off):
    o = peb_off(geo, i) + vid_off
    h = bytes(fw[o:o + VID_HDR_SIZE])
    if h[:4] != VID_MAGIC:
        return None
    return {
        "version": h[4],
        "vol_type": h[VID_VOL_TYPE],
        "copy_flag": h[VID_COPY_FLAG],
        "compat": h[VID_COMPAT],
        "vol_id": struct.unpack_from(">I", h, VID_VOL_ID)[0],
        "lnum": struct.unpack_from(">I", h, VID_LNUM)[0],
        "data_size": struct.unpack_from(">I", h, VID_DATA_SIZE)[0],
        "used_ebs": struct.unpack_from(">I", h, VID_USED_EBS)[0],
        "data_pad": struct.unpack_from(">I", h, VID_DATA_PAD)[0],
        "data_crc": struct.unpack_from(">I", h, VID_DATA_CRC)[0],
        "sqnum": struct.unpack_from(">Q", h, 0x28)[0],
        "hdr_crc": struct.unpack_from(">I", h, VID_HDR_CRC)[0],
        "crc_ok": crc32_ubi(h[:60]) == struct.unpack_from(">I", h, VID_HDR_CRC)[0],
    }


def volumes(fw, geo):
    """{vol_id: {lnum: peb}} of the mapped PEBs, and the VID offsets."""
    vid_off, data_off = offsets(fw, geo)
    vols = {}
    for i in range(geo.peb_count):
        v = vid_header(fw, geo, i, vid_off)
        if v is None:
            continue
        lebs = vols.setdefault(v["vol_id"], {})
        if v["lnum"] in lebs:
            raise FwError(f"UBI: vol {v['vol_id']} LEB {v['lnum']} in PEBs {lebs[v['lnum']]} and {i}")
        lebs[v["lnum"]] = i
    return vols, vid_off, data_off


def vtbl(fw, geo):
    """The volume table records (from the layout volume's LEB 0): {vol_id:
    {reserved_pebs, vol_type, data_pad, name}}."""
    vols, vid_off, data_off = volumes(fw, geo)
    lay = vols.get(LAYOUT_VOL_ID, {})
    if 0 not in lay:
        raise FwError("UBI: no layout volume")
    o = peb_off(geo, lay[0]) + data_off
    # UBI's vtbl_slots: as many records as fit in a LEB, at most 128
    slots = min(MAX_VOLUMES, (geo.peb_size - data_off) // VTBL_REC_SIZE)
    recs = {}
    for r in range(slots):
        rec = bytes(fw[o + r * VTBL_REC_SIZE:o + (r + 1) * VTBL_REC_SIZE])
        rp, align, dpad, vt, _upd, nlen = struct.unpack_from(">IIIBBH", rec, 0)
        if crc32_ubi(rec[:168]) != struct.unpack_from(">I", rec, 168)[0]:
            raise FwError(f"UBI: volume table record {r} CRC mismatch")
        if rp == 0:
            continue
        recs[r] = {"reserved_pebs": rp, "alignment": align, "data_pad": dpad,
                   "vol_type": vt, "name": rec[16:16 + nlen].decode("latin-1")}
    return recs


def squashfs_volume(fw, geo):
    """The vol_id holding the squashfs (the volume whose LEB 0 starts with
    "hsqs") and its PEBs in LEB order."""
    vols, vid_off, data_off = volumes(fw, geo)
    for vid, lebs in sorted(vols.items()):
        if vid == LAYOUT_VOL_ID or 0 not in lebs:
            continue
        o = peb_off(geo, lebs[0]) + data_off
        if fw[o:o + 4] == b"hsqs":
            return vid, lebs, vid_off, data_off
    raise FwError("UBI: no volume starts with a squashfs superblock")


# ------------------------------------------------------------ squashfs


def extract_squashfs_blob(fw, geo=X20):
    """The squashfs image (up to its bytes_used) from the squashfs volume."""
    _vid, lebs, vid_off, data_off = squashfs_volume(fw, geo)
    leb_size = geo.peb_size - data_off
    chunks = []
    for lnum in range(len(lebs)):
        if lnum not in lebs:
            break
        o = peb_off(geo, lebs[lnum]) + data_off
        chunks.append(bytes(fw[o:o + leb_size]))
    blob = b"".join(chunks)
    bytes_used = struct.unpack_from("<Q", blob, 40)[0]
    if bytes_used > len(blob):
        raise FwError(f"squashfs bytes_used {bytes_used} beyond the volume ({len(blob)})")
    return blob[:bytes_used]


SQFS_COMP = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


def squashfs_params(blob):
    if blob[:4] != b"hsqs":
        raise FwError("squashfs magic mismatch")
    block_size = struct.unpack_from("<I", blob, 12)[0]
    comp_id = struct.unpack_from("<H", blob, 20)[0]
    if comp_id not in SQFS_COMP:
        raise FwError(f"squashfs: unknown compressor {comp_id}")
    return block_size, SQFS_COMP[comp_id]


SQFS_FLAGS_OFF = 24  # squashfs superblock: flags (le16)


def rebuild_squashfs(rootdir, orig_sqfs, mksquashfs="mksquashfs"):
    """A squashfs of rootdir with the stock one's compressor and block size."""
    block_size, comp = squashfs_params(orig_sqfs)
    print(f"  stock squashfs: block_size={block_size}, compression={comp}")
    fd, tmp_path = tempfile.mkstemp(suffix=".sqfs")
    os.close(fd)
    cmd = [mksquashfs, rootdir, tmp_path, "-noappend", "-comp", comp,
           "-b", str(block_size), "-all-root", "-xattrs-exclude", ".*", "-quiet"]
    print(f"  running: {' '.join(cmd)}")
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if r.returncode != 0:
            raise FwError(f"mksquashfs failed:\n{r.stderr}")
        with open(tmp_path, "rb") as f:
            return f.read()
    finally:
        os.unlink(tmp_path)


# ------------------------------------------------------------- inject


def inject_squashfs(fw, new_sqfs, geo=X20, layout="pad"):
    """Write new_sqfs into the squashfs volume's LEBs and fix its VID
    headers as Linux UBI checks them on attach (io.c validate_vid_hdr,
    attach.c validate_vid_hdr, vtbl.c init_volumes):

      static volume: every VID header of the volume carries the same
        used_ebs; LEBs 0..used_ebs-2 hold data_size = the usable LEB size;
        LEB used_ebs-1 holds 1..usable bytes; no LEB at or above used_ebs
        may be mapped; every LEB below used_ebs must be (else the volume is
        "corrupted"); data_crc covers data_size bytes.
      dynamic volume: data_size, used_ebs and data_crc stay 0 (copy_flag 0).

    layout "pad" (the default) keeps every LEB the stock image maps
    mapped: the squashfs is zero-padded (squashfs reads up to bytes_used
    only), so the PEBs keep the shape stock has and no free PEB appears in
    the middle of the image. layout "unmap" maps only the LEBs the squashfs
    needs: each other PEB keeps its EC header and gets an all-0xFF VID
    header page and data area (a free PEB, as UBI expects one). The stock
    image has no free PEB, so whether CFE's NAND write leaves an all-0xFF
    page programmable is unproven: "pad" avoids the question.

    Returns the number of LEBs the squashfs uses."""
    if layout not in ("pad", "unmap"):
        raise FwError(f"layout {layout!r}: want pad or unmap")
    vol_id, lebs, vid_off, data_off = squashfs_volume(fw, geo)
    n_lebs = len(lebs)
    if sorted(lebs) != list(range(n_lebs)):
        raise FwError(f"UBI: vol {vol_id} LEBs are not 0..{n_lebs - 1}")
    first = vid_header(fw, geo, lebs[0], vid_off)
    vol_type = first["vol_type"]
    if vol_type not in (VID_STATIC, VID_DYNAMIC):
        raise FwError(f"UBI: vol {vol_id} vol_type {vol_type}")
    leb_size = geo.peb_size - data_off - first["data_pad"]
    if first["data_pad"]:
        raise FwError("UBI: data_pad is not 0 (not supported)")
    capacity = n_lebs * leb_size
    if len(new_sqfs) > capacity:
        raise FwError(f"squashfs is {len(new_sqfs)} bytes; the volume holds {capacity} "
                      f"({n_lebs} LEBs of {leb_size})")
    if layout == "pad":
        # as many bytes as stock's volume holds, at least: every stock LEB
        # stays mapped, and a static volume's last LEB is never empty
        stock_bytes = (n_lebs - 1) * leb_size + (first["data_size"] if n_lebs == 1 else
                                                vid_header(fw, geo, lebs[n_lebs - 1], vid_off)["data_size"])
        if vol_type == VID_DYNAMIC:
            stock_bytes = capacity
        total = max(len(new_sqfs), stock_bytes, (n_lebs - 1) * leb_size + 1)
    else:
        total = max(len(new_sqfs), 1)
    used = (total + leb_size - 1) // leb_size
    payload = bytes(new_sqfs) + b"\x00" * (total - len(new_sqfs))
    for lnum in range(n_lebs):
        p = peb_off(geo, lebs[lnum])
        v = p + vid_off
        d = p + data_off
        if lnum >= used:
            # unmapped: EC header kept, VID page and data erased
            fw[v:p + geo.peb_size] = b"\xff" * (p + geo.peb_size - v)
            continue
        chunk = payload[lnum * leb_size:(lnum + 1) * leb_size]
        fw[d:d + len(chunk)] = chunk
        fw[d + len(chunk):p + geo.peb_size] = b"\xff" * (p + geo.peb_size - d - len(chunk))
        if vol_type == VID_STATIC:
            struct.pack_into(">I", fw, v + VID_DATA_SIZE, len(chunk))
            struct.pack_into(">I", fw, v + VID_USED_EBS, used)
        else:
            if fw[v + VID_COPY_FLAG]:
                raise FwError(f"UBI: dynamic vol {vol_id} LEB {lnum} has copy_flag set")
            struct.pack_into(">I", fw, v + VID_DATA_SIZE, 0)
            struct.pack_into(">I", fw, v + VID_USED_EBS, 0)
            struct.pack_into(">I", fw, v + VID_DATA_CRC, 0)
    print(f"  squashfs {len(new_sqfs)} bytes in {used}/{n_lebs} LEBs "
          f"({capacity - len(new_sqfs)} bytes free, layout {layout})")
    return used


# ----------------------------------------------------------- checksums


def fix_ubi_vid_crcs(fw, geo=X20):
    """Recompute data_crc (where UBI checks it: a static volume, or a copy)
    and hdr_crc of every PEB with a VID header."""
    vid_off, data_off = offsets(fw, geo)
    fixed = 0
    for i in range(geo.peb_count):
        v = vid_header(fw, geo, i, vid_off)
        if v is None:
            continue
        o = peb_off(geo, i) + vid_off
        ds = v["data_size"]
        if (v["vol_type"] == VID_STATIC or v["copy_flag"]) and 0 < ds <= geo.peb_size - data_off:
            d = peb_off(geo, i) + data_off
            struct.pack_into(">I", fw, o + VID_DATA_CRC, crc32_ubi(fw[d:d + ds]))
        struct.pack_into(">I", fw, o + VID_HDR_CRC, crc32_ubi(fw[o:o + 60]))
        fixed += 1
    print(f"  fixed {fixed} UBI VID header CRCs")


def fix_wfi_crc(fw, geo=X20):
    crc = crc32_ubi(fw[geo.jffs2_start:geo.wfi_crc_off])
    struct.pack_into("<I", fw, geo.wfi_crc_off, crc)
    print(f"  WFI CRC: 0x{crc:08x}")


def tplink_md5(fw):
    work = bytearray(fw)
    work[IVT_ZERO_START:IVT_ZERO_END] = b"\x00" * (IVT_ZERO_END - IVT_ZERO_START)
    return hashlib.md5(TPLINK_MD5_SALT + bytes(work[0x14:])).digest()


def fix_tplink_md5(fw):
    md5 = tplink_md5(fw)
    fw[MD5_OFF:MD5_OFF + MD5_LEN] = md5
    print(f"  MD5: {md5.hex()}")


def fix_all(fw, geo=X20):
    fix_ubi_vid_crcs(fw, geo)
    fix_wfi_crc(fw, geo)
    fix_tplink_md5(fw)


# -------------------------------------------------------------- verify


def check_ubi(fw, geo=X20):
    """What Linux UBI would reject on attach, as a list of errors."""
    errs = []
    try:
        vid_off, data_off = offsets(fw, geo)
    except FwError as e:
        return [str(e)]
    leb_size = geo.peb_size - data_off
    vols = {}
    for i in range(geo.peb_count):
        ec = ec_header(fw, geo, i)
        if ec is None:
            if set(fw[peb_off(geo, i):peb_off(geo, i) + geo.peb_size]) != {0xFF}:
                errs.append(f"PEB {i}: no EC header but not erased")
            continue
        if not ec["crc_ok"]:
            errs.append(f"PEB {i}: EC header CRC mismatch")
        o = peb_off(geo, i) + vid_off
        if fw[o:o + 4] != VID_MAGIC:
            # a free PEB: UBI writes its VID header and data later, unerased
            if set(fw[o:peb_off(geo, i) + geo.peb_size]) != {0xFF}:
                errs.append(f"PEB {i}: no VID header but VID page/data not all 0xFF")
            continue
        v = vid_header(fw, geo, i, vid_off)
        where = f"PEB {i} (vol {v['vol_id']:#x} LEB {v['lnum']})"
        if not v["crc_ok"]:
            errs.append(f"{where}: VID hdr_crc mismatch")
        vt, ds, ue = v["vol_type"], v["data_size"], v["used_ebs"]
        if vt not in (VID_DYNAMIC, VID_STATIC):
            errs.append(f"{where}: vol_type {vt}")
            continue
        if v["copy_flag"] not in (0, 1):
            errs.append(f"{where}: copy_flag {v['copy_flag']}")
        if v["vol_id"] >= MAX_VOLUMES and v["vol_id"] < INTERNAL_VOL_START:
            errs.append(f"{where}: vol_id out of range")
        if v["vol_id"] < INTERNAL_VOL_START and v["compat"] != 0:
            errs.append(f"{where}: compat {v['compat']} on a user volume")
        usable = leb_size - v["data_pad"]
        if ds > usable:
            errs.append(f"{where}: data_size {ds} > usable {usable}")
        if vt == VID_STATIC:
            if ue == 0:
                errs.append(f"{where}: static with used_ebs 0")
            if ds == 0:
                errs.append(f"{where}: static with data_size 0")
            if ue and v["lnum"] < ue - 1 and ds != usable:
                errs.append(f"{where}: data_size {ds} != {usable} below the last LEB")
            if ue and v["lnum"] > ue - 1:
                errs.append(f"{where}: LEB at or above used_ebs {ue} is mapped")
        elif v["copy_flag"] == 0:
            if v["data_crc"] != 0 or ds != 0:
                errs.append(f"{where}: dynamic with data_crc/data_size set")
            if ue != 0:
                errs.append(f"{where}: dynamic with used_ebs {ue}")
        if (vt == VID_STATIC or v["copy_flag"]) and 0 < ds <= usable:
            d = peb_off(geo, i) + data_off
            if crc32_ubi(fw[d:d + ds]) != v["data_crc"]:
                errs.append(f"{where}: data_crc mismatch")
        vol = vols.setdefault(v["vol_id"], {"type": vt, "used_ebs": ue, "pad": v["data_pad"], "lebs": set()})
        if vol["type"] != vt or vol["used_ebs"] != ue or vol["pad"] != v["data_pad"]:
            errs.append(f"{where}: vol_type/used_ebs/data_pad differ from the volume's other LEBs")
        if v["lnum"] in vol["lebs"]:
            errs.append(f"{where}: LEB mapped twice")
        vol["lebs"].add(v["lnum"])
    try:
        table = vtbl(fw, geo)
    except FwError as e:
        errs.append(str(e))
        table = None
    for vol_id, vol in sorted(vols.items()):
        if vol_id == LAYOUT_VOL_ID:
            continue
        if table is not None:
            rec = table.get(vol_id)
            if rec is None:
                errs.append(f"vol {vol_id}: mapped PEBs but no volume table record")
            else:
                if rec["vol_type"] != vol["type"]:
                    errs.append(f"vol {vol_id}: volume table type {rec['vol_type']} != VID {vol['type']}")
                if max(vol["lebs"]) >= rec["reserved_pebs"]:
                    errs.append(f"vol {vol_id}: LEB {max(vol['lebs'])} beyond reserved_pebs {rec['reserved_pebs']}")
        if vol["type"] == VID_STATIC and vol["lebs"] != set(range(vol["used_ebs"])):
            missing = sorted(set(range(vol["used_ebs"])) - vol["lebs"])
            errs.append(f"vol {vol_id}: static volume misses LEBs {missing[:8]} (UBI marks it corrupted)")
    return errs


def verify_fw(fw, stock, geo=X20):
    """Every check of a built image against the stock one (an empty list
    when it passes)."""
    errors = []
    if len(fw) != len(stock):
        errors.append(f"size mismatch: {len(fw)} vs stock {len(stock)}")
        return errors
    if fw[:4] != stock[:4]:
        errors.append("file size header changed")
    if struct.unpack_from(">I", fw, 0)[0] != len(fw):
        errors.append("file size header is not the file's size")
    if fw[geo.jffs2_start:geo.ubi_start] != stock[geo.jffs2_start:geo.ubi_start]:
        errors.append("JFFS2 bootfs modified (kernel changed: this will likely brick)")
    if fw[0x14:0x100] != stock[0x14:0x100]:
        errors.append("vendor info changed")
    if fw[0x100:IVT_ZERO_START] != stock[0x100:IVT_ZERO_START]:
        errors.append("IVT markers changed")
    if fw[IVT_ZERO_START:IVT_ZERO_END] != stock[IVT_ZERO_START:IVT_ZERO_END]:
        errors.append("RSA signature block changed")
    if fw[IVT_ZERO_END:geo.jffs2_start] != stock[IVT_ZERO_END:geo.jffs2_start]:
        errors.append("vendor/partition table area changed")
    for i in range(geo.peb_count):
        o = peb_off(geo, i)
        if fw[o:o + EC_HDR_SIZE] != stock[o:o + EC_HDR_SIZE]:
            errors.append(f"UBI EC header changed at PEB {i}")
            break
    if fw[geo.wfi_crc_off + 4:] != stock[geo.wfi_crc_off + 4:]:
        errors.append("WFI tag/metadata after the CRC changed")
    if fw[MD5_OFF:MD5_OFF + MD5_LEN] != tplink_md5(fw):
        errors.append("MD5 verification failed")
    stored = struct.unpack_from("<I", fw, geo.wfi_crc_off)[0]
    want = crc32_ubi(fw[geo.jffs2_start:geo.wfi_crc_off])
    if stored != want:
        errors.append(f"WFI CRC verification failed: stored=0x{stored:08x} expected=0x{want:08x}")
    # the layout volume must be stock's byte for byte
    try:
        vols, vid_off, _ = volumes(fw, geo)
        svols, _, _ = volumes(stock, geo)
        if vols.get(LAYOUT_VOL_ID) != svols.get(LAYOUT_VOL_ID):
            errors.append("UBI layout volume moved")
        else:
            for p in vols.get(LAYOUT_VOL_ID, {}).values():
                o = peb_off(geo, p)
                if fw[o:o + geo.peb_size] != stock[o:o + geo.peb_size]:
                    errors.append(f"UBI layout volume PEB {p} changed")
        if set(vols) - {LAYOUT_VOL_ID} - set(svols):
            errors.append("UBI has a volume stock does not")
    except FwError as e:
        errors.append(str(e))
    errors += check_ubi(fw, geo)
    try:
        blob = extract_squashfs_blob(fw, geo)
        squashfs_params(blob)
        # the superblock flags must be stock's: an image with NO_XATTRS
        # (0x0200, mksquashfs -no-xattrs) where stock has an xattr table
        # never booted on this kernel (owner's v4/v5 builds)
        got = struct.unpack_from("<H", blob, SQFS_FLAGS_OFF)[0]
        want = struct.unpack_from("<H", extract_squashfs_blob(stock, geo), SQFS_FLAGS_OFF)[0]
        if got != want:
            errors.append(f"squashfs flags 0x{got:04x}, stock has 0x{want:04x}")
    except (FwError, struct.error) as e:
        errors.append(f"squashfs: {e}")
    return errors


# ------------------------------------------------------- ELF NEEDED


def elf_needed(path):
    """DT_NEEDED of an ELF file (32/64-bit, either endian), or None when it
    is not a dynamic ELF."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if data[:4] != b"\x7fELF" or len(data) < 52:
        return None
    is64 = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    try:
        if is64:
            phoff, = struct.unpack_from(e + "Q", data, 32)
            phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
        else:
            phoff, = struct.unpack_from(e + "I", data, 28)
            phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
        loads, dyn = [], None
        for k in range(phnum):
            o = phoff + k * phentsize
            if is64:
                p_type, _fl, p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(e + "IIQQQQ", data, o)
            else:
                p_type, p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(e + "IIIII", data, o)
            if p_type == 1:
                loads.append((p_vaddr, p_offset, p_filesz))
            elif p_type == 2:
                dyn = (p_offset, p_filesz)
        if dyn is None:
            return None
        ent = 16 if is64 else 8
        fmt = e + ("qQ" if is64 else "iI")
        needed, strtab = [], None
        for o in range(dyn[0], dyn[0] + dyn[1], ent):
            tag, val = struct.unpack_from(fmt, data, o)
            if tag == 0:
                break
            if tag == 1:
                needed.append(val)
            elif tag == 5:
                strtab = val
        if strtab is None:
            return []
        base = None
        for vaddr, off, size in loads:
            if vaddr <= strtab < vaddr + size:
                base = strtab - vaddr + off
        if base is None:
            return []
        out = []
        for n in needed:
            end = data.index(b"\x00", base + n)
            out.append(data[base + n:end].decode("latin-1"))
        return out
    except (struct.error, ValueError):
        return None


LIB_DIRS = ("lib", "usr/lib", "lib/tp", "usr/lib/tp")


def unresolved_libs(rootdir):
    """{file: [missing NEEDED]} for the ELF files under rootdir."""
    have = set()
    for d in LIB_DIRS:
        p = os.path.join(rootdir, d)
        if os.path.isdir(p):
            have.update(os.listdir(p))
    out = {}
    for dirpath, _dirs, files in os.walk(rootdir):
        for name in files:
            p = os.path.join(dirpath, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            needed = elf_needed(p)
            if not needed:
                continue
            miss = [n for n in needed if n not in have]
            if miss:
                out[os.path.relpath(p, rootdir)] = miss
    return out


def broken_libs(stock_root, new_root):
    """What the new tree lacks that the stock one had: {file: [libs]} of
    the files whose NEEDED resolved in stock but not in the new tree."""
    before = unresolved_libs(stock_root)
    after = unresolved_libs(new_root)
    out = {}
    for f, miss in after.items():
        new = sorted(set(miss) - set(before.get(f, [])))
        if new:
            out[f] = new
    return out


def _resolves(root, link):
    """Whether the symlink at root/link resolves inside root (an absolute
    target is read relative to root, as on the unit)."""
    path = link
    for _ in range(40):
        full = os.path.join(root, path)
        if not os.path.islink(full):
            return os.path.exists(full)
        t = os.readlink(full)
        if t.startswith("/"):
            path = os.path.normpath(t.lstrip("/"))
        else:
            path = os.path.normpath(os.path.join(os.path.dirname(path), t))
        if path.startswith(".."):
            return False
    return False


def prune_links(stock_root, root):
    """Remove the symlinks of root that resolved in stock_root but dangle
    now (the strip took their target). Returns them."""
    gone = []
    for dirpath, dirs, files in os.walk(root):
        for name in files + dirs:
            full = os.path.join(dirpath, name)
            if not os.path.islink(full):
                continue
            rel = os.path.relpath(full, root)
            if not _resolves(root, rel) and _resolves(stock_root, rel):
                os.unlink(full)
                gone.append(rel)
    return sorted(gone)


# ------------------------------------------------------------ commands


def cmd_extract(args):
    fw = read_fw(args.firmware)
    blob = extract_squashfs_blob(fw)
    os.makedirs(args.outdir, exist_ok=True)
    sqfs_path = os.path.join(args.outdir, "rootfs.sqfs")
    with open(sqfs_path, "wb") as f:
        f.write(blob)
    print(f"  squashfs: {len(blob)} bytes in {sqfs_path}")
    rootdir = os.path.join(args.outdir, "rootfs")
    if os.path.exists(rootdir):
        shutil.rmtree(rootdir)
    r = subprocess.run([args.unsquashfs, "-no-xattrs", "-d", rootdir, sqfs_path],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        raise FwError(f"unsquashfs failed:\n{r.stderr}")
    print(f"  rootfs in {rootdir}")


def build_image(stock, rootdir, layout="pad", mksquashfs="mksquashfs", geo=X20):
    fw = bytearray(stock)
    new_sqfs = rebuild_squashfs(rootdir, extract_squashfs_blob(stock, geo), mksquashfs)
    inject_squashfs(fw, new_sqfs, geo, layout)
    fix_all(fw, geo)
    errors = verify_fw(fw, stock, geo)
    if errors:
        raise FwError("verify failed:\n  " + "\n  ".join(errors))
    return fw


def cmd_build(args):
    stock = read_fw(args.firmware)
    fw = build_image(stock, args.rootdir, args.layout, args.mksquashfs)
    print("  verify: all checks passed")
    write_fw(fw, args.output)
    print(f"  SHA256: {hashlib.sha256(fw).hexdigest()}")


def cmd_fixcrc(args):
    fw = read_fw(args.firmware)
    fix_all(fw)
    write_fw(fw, args.output)
    print(f"  SHA256: {hashlib.sha256(fw).hexdigest()}")


def cmd_verify(args):
    errors = verify_fw(read_fw(args.built), read_fw(args.stock))
    if errors:
        for e in errors:
            print(f"  FAIL: {e}")
        raise FwError(f"{args.built}: {len(errors)} check(s) failed")
    print(f"  {args.built}: all checks passed")


def cmd_elfdeps(args):
    broken = broken_libs(args.stock_root, args.new_root)
    for f, libs in sorted(broken.items()):
        print(f"  {f}: needs {', '.join(libs)}")
    if broken:
        raise FwError(f"{len(broken)} file(s) need a library the new tree lacks")
    print("  every shared library the stock tree resolved still resolves")


def cmd_prune_links(args):
    gone = prune_links(args.stock_root, args.new_root)
    for g in gone:
        print(f"  removed dangling link /{g}")
    print(f"  {len(gone)} dangling link(s) removed")


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Deco X20 V2 firmware image tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    ex = sub.add_parser("extract", help="extract the rootfs of an image")
    ex.add_argument("firmware")
    ex.add_argument("outdir")
    ex.add_argument("--unsquashfs", default="unsquashfs")
    bd = sub.add_parser("build", help="build an image from a rootfs tree")
    bd.add_argument("firmware", help="stock image (the template)")
    bd.add_argument("rootdir")
    bd.add_argument("output")
    bd.add_argument("--layout", choices=("pad", "unmap"), default="pad",
                    help="pad: keep every stock LEB mapped (default); unmap: free the unused ones")
    bd.add_argument("--mksquashfs", default="mksquashfs")
    fc = sub.add_parser("fixcrc", help="recompute every checksum of an image")
    fc.add_argument("firmware")
    fc.add_argument("output")
    vf = sub.add_parser("verify", help="check a built image against stock")
    vf.add_argument("stock")
    vf.add_argument("built")
    ed = sub.add_parser("elfdeps", help="shared libraries a stripped tree no longer has")
    ed.add_argument("stock_root")
    ed.add_argument("new_root")
    pl = sub.add_parser("prune-links", help="remove the links a strip left dangling")
    pl.add_argument("stock_root")
    pl.add_argument("new_root")
    args = p.parse_args(argv)
    try:
        {"extract": cmd_extract, "build": cmd_build, "fixcrc": cmd_fixcrc,
         "verify": cmd_verify, "elfdeps": cmd_elfdeps,
         "prune-links": cmd_prune_links}[args.cmd](args)
    except FwError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
