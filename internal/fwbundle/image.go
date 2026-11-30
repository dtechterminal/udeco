// SPDX-License-Identifier: GPL-2.0-or-later

package fwbundle

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"os"
	"time"
)

// layout is a device's whole-flash image as its bootloader takes it (for
// the Deco X20 V2, the stock TP-Link .bin that CFE's recovery page
// accepts; the owner's firmware plan, section 2):
//
//	[0, 4)                   file size, big-endian
//	[md5Off, md5Off+16)      MD5(salt || image[0x14:]) with [ivtStart, ivtEnd) zeroed
//	[bootfsStart, rootfsStart) JFFS2 bootfs (kernel and DTB), never modified
//	[rootfsStart, crcOff)    UBI rootfs (the squashfs volume)
//	[crcOff, crcOff+4)       WFI CRC, little-endian: ^crc32(image[bootfsStart:crcOff])
//	[crcOff+4, end)          WFI metadata
type layout struct {
	md5Off, ivtStart, ivtEnd int64
	bootfsStart, rootfsStart int64
	crcOff                   int64
	minSize                  int64
	salt                     [16]byte
}

func (l *layout) rootfsSize() int64 { return l.crcOff - l.rootfsStart }
func (l *layout) bootfsSize() int64 { return l.rootfsStart - l.bootfsStart }

var decoX20 = layout{
	md5Off:      0x04,
	ivtStart:    0x130,
	ivtEnd:      0x1B0,
	bootfsStart: 0x1814,
	rootfsStart: 0x341814,
	crcOff:      0x1961814,
	minSize:     0x1961818,
	salt: [16]byte{
		0x7a, 0x2b, 0x15, 0xed, 0x9b, 0x98, 0x59, 0x6d,
		0xe5, 0x04, 0xab, 0x44, 0xac, 0x2a, 0x9f, 0x4e,
	},
}

// stockBootfs lists, per device, the SHA-256 of every stock bootfs a
// udeco image may carry, with the stock release it comes from. udeco
// never builds a kernel: an image whose bootfs is none of these was not
// made from a stock image the project has checked.
var stockBootfs = map[string]map[string]string{
	DeviceDecoX20: {
		// X20_X25_W3600v2--up-ver1-3-0-P1[20250912-rel56370]-US_EU_JP,
		// sha256 178428670fd265ee737489915ce2ff867e393e8a422d32d2dbf84e316ea9220c
		"6581741b5c80c23993663aa0dd69283a27404d41132bfc8f0d4f7a910adc3407": "1.3.0 P1 Build 20250912 Rel. 56370",
	},
}

// StockBootfs names the stock release whose bootfs has SHA-256 sum on
// device dev, or returns false when the project knows no such bootfs.
func StockBootfs(dev, sum string) (string, bool) {
	r, ok := stockBootfs[dev][sum]
	return r, ok
}

// ImageInfo is what InspectImage found in a firmware image.
type ImageInfo struct {
	Size   int64
	SHA256 string
	Bootfs Region
	Rootfs Region
}

// InspectImage reads a whole firmware image for device dev once, checks
// its size field, TP-Link MD5 and WFI CRC (what CFE checks before it
// flashes), and returns the hashes of the image, its bootfs and its
// rootfs.
func InspectImage(dev string, r io.ReaderAt, size int64) (*ImageInfo, error) {
	d, err := lookup(dev)
	if err != nil {
		return nil, err
	}
	l := d.layout
	if size < l.minSize || size > d.maxImage {
		return nil, fmt.Errorf("%w: %d bytes, out of range [%d, %d]", ErrImage, size, l.minSize, d.maxImage)
	}
	hdr := make([]byte, l.bootfsStart)
	if _, err := r.ReadAt(hdr, 0); err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrImage, err)
	}
	if got := int64(binary.BigEndian.Uint32(hdr)); got != size {
		return nil, fmt.Errorf("%w: size field %d, file %d", ErrImage, got, size)
	}
	var stored [4]byte
	if _, err := r.ReadAt(stored[:], l.crcOff); err != nil {
		return nil, fmt.Errorf("%w: WFI CRC: %v", ErrImage, err)
	}

	all, boot, root := sha256.New(), sha256.New(), sha256.New()
	sum := md5.New()
	crc := crc32.NewIEEE()
	sum.Write(l.salt[:])
	work := append([]byte(nil), hdr...)
	clear(work[l.ivtStart:l.ivtEnd])
	sum.Write(work[0x14:])
	all.Write(hdr)

	// the rest once, each hash fed the part of each chunk in its range
	type span struct {
		h          hash.Hash
		start, end int64
	}
	spans := []span{
		{all, l.bootfsStart, size},
		{sum, l.bootfsStart, size},
		{crc, l.bootfsStart, l.crcOff},
		{boot, l.bootfsStart, l.rootfsStart},
		{root, l.rootfsStart, l.crcOff},
	}
	buf := make([]byte, 1<<20)
	for off := l.bootfsStart; off < size; {
		n := int64(len(buf))
		if size-off < n {
			n = size - off
		}
		if _, err := r.ReadAt(buf[:n], off); err != nil {
			return nil, fmt.Errorf("%w: at %#x: %v", ErrImage, off, err)
		}
		for _, s := range spans {
			lo, hi := max(off, s.start), min(off+n, s.end)
			if lo < hi {
				s.h.Write(buf[lo-off : hi-off])
			}
		}
		off += n
	}
	if got, want := sum.Sum(nil), hdr[l.md5Off:l.md5Off+16]; !bytes.Equal(got, want) {
		return nil, fmt.Errorf("%w: TP-Link MD5 %x, computed %x", ErrImage, want, got)
	}
	if got, want := binary.LittleEndian.Uint32(stored[:]), ^crc.Sum32(); got != want {
		return nil, fmt.Errorf("%w: WFI CRC %#08x, computed %#08x", ErrImage, got, want)
	}
	return &ImageInfo{
		Size:   size,
		SHA256: hex.EncodeToString(all.Sum(nil)),
		Bootfs: Region{Size: l.bootfsSize(), SHA256: hex.EncodeToString(boot.Sum(nil))},
		Rootfs: Region{Size: l.rootfsSize(), SHA256: hex.EncodeToString(root.Sum(nil))},
	}, nil
}

func inspectFile(dev, path string) (*ImageInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return InspectImage(dev, f, st.Size())
}

// NewFirmwareManifest makes the manifest of the firmware image at path.
// The image must pass InspectImage; whether its bootfs is a known stock
// one is the caller's check (StockBootfs).
func NewFirmwareManifest(dev, version, minFrom string, created time.Time, path string) (*Manifest, *ImageInfo, error) {
	name, err := FirmwareName(dev, version)
	if err != nil {
		return nil, nil, err
	}
	info, err := inspectFile(dev, path)
	if err != nil {
		return nil, nil, err
	}
	m := &Manifest{
		Schema:         Schema,
		Device:         dev,
		Version:        version,
		Kind:           KindFirmware,
		Image:          File{Name: name, Size: info.Size, SHA256: info.SHA256},
		Rootfs:         &Region{Size: info.Rootfs.Size, SHA256: info.Rootfs.SHA256},
		BootfsSHA256:   info.Bootfs.SHA256,
		MinFromVersion: minFrom,
		Created:        created.UTC().Format(time.RFC3339),
	}
	if err := m.Validate(); err != nil {
		return nil, nil, err
	}
	return m, info, nil
}

// NewAgentManifest makes the manifest of the agent gzip at path. The
// unpacked file must be an ELF binary for the device's CPU.
func NewAgentManifest(dev, version, minFrom string, created time.Time, path string) (*Manifest, error) {
	name, err := AgentName(dev)
	if err != nil {
		return nil, err
	}
	d, _ := lookup(dev)
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gzSum := sha256.New()
	gzSize, err := io.Copy(gzSum, io.LimitReader(f, d.maxAgentGz+1))
	if err != nil {
		return nil, err
	}
	if gzSize > d.maxAgentGz {
		return nil, fmt.Errorf("%w: %s is over %d bytes", ErrSize, path, d.maxAgentGz)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	bin, err := unpackAgent(d, f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	m := &Manifest{
		Schema:         Schema,
		Device:         dev,
		Version:        version,
		Kind:           KindAgent,
		Image:          File{Name: name, Size: gzSize, SHA256: hex.EncodeToString(gzSum.Sum(nil))},
		Binary:         bin,
		MinFromVersion: minFrom,
		Created:        created.UTC().Format(time.RFC3339),
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}

// unpackAgent gunzips r, at most the device's largest binary, and returns
// the unpacked size and md5 after checking it is an ELF for the device.
func unpackAgent(d device, r io.Reader) (*Binary, error) {
	zr, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return nil, fmt.Errorf("%w: gzip: %v", ErrImage, err)
	}
	h := md5.New()
	var head [20]byte
	n, err := io.ReadFull(zr, head[:])
	if err != nil {
		return nil, fmt.Errorf("%w: agent binary: %v", ErrImage, err)
	}
	// ELF, 32-bit, little-endian (every device listed is), the device's
	// e_machine
	if string(head[:4]) != "\x7fELF" || head[4] != 1 || head[5] != 1 ||
		binary.LittleEndian.Uint16(head[18:]) != d.elfMachine {
		return nil, fmt.Errorf("%w: the agent binary is not a 32-bit little-endian ELF for machine %d", ErrImage, d.elfMachine)
	}
	h.Write(head[:])
	rest, err := io.Copy(h, io.LimitReader(zr, d.maxBinary-int64(n)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: gzip: %v", ErrImage, err)
	}
	size := int64(n) + rest
	if size > d.maxBinary {
		return nil, fmt.Errorf("%w: the agent binary is over %d bytes", ErrSize, d.maxBinary)
	}
	return &Binary{Size: size, MD5: hex.EncodeToString(h.Sum(nil))}, nil
}

// CheckBinary checks that r, an unpacked agent binary, has the manifest's
// binary size and md5. It reads at most one byte more than that size.
func (m *Manifest) CheckBinary(r io.Reader) error {
	if m.Binary == nil {
		return fmt.Errorf("%w: the bundle is %q, not an agent", ErrKind, m.Kind)
	}
	h := md5.New()
	n, err := io.Copy(h, io.LimitReader(r, m.Binary.Size+1))
	if err != nil {
		return err
	}
	if n != m.Binary.Size {
		return fmt.Errorf("%w: read %d bytes, want %d", ErrSize, n, m.Binary.Size)
	}
	return hashEqual(h.Sum(nil), m.Binary.MD5)
}

// CheckContents is CheckFile and then a check of what is inside the file:
// a firmware image must pass InspectImage with the manifest's bootfs and
// rootfs; an agent gzip must unpack to the manifest's binary.
func (m *Manifest) CheckContents(path string) error {
	if err := m.CheckFile(path); err != nil {
		return err
	}
	d, err := lookup(m.Device)
	if err != nil {
		return err
	}
	switch m.Kind {
	case KindFirmware:
		info, err := inspectFile(m.Device, path)
		if err != nil {
			return err
		}
		if info.Bootfs.SHA256 != m.BootfsSHA256 {
			return fmt.Errorf("%w: bootfs %s, the manifest %s", ErrHash, info.Bootfs.SHA256, m.BootfsSHA256)
		}
		if info.Rootfs != *m.Rootfs {
			return fmt.Errorf("%w: rootfs %+v, the manifest %+v", ErrHash, info.Rootfs, *m.Rootfs)
		}
	case KindAgent:
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		bin, err := unpackAgent(d, f)
		if err != nil {
			return err
		}
		if *bin != *m.Binary {
			return fmt.Errorf("%w: unpacked binary %+v, the manifest %+v", ErrHash, *bin, *m.Binary)
		}
	}
	return nil
}
