// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// LinuxMTD is the kernel's MTD character devices under root (/dev/mtdN,
// /proc/mtd). Only the A/B writer uses it, and only with
// abSlotSwitchVerified.
type LinuxMTD struct{ Root string }

func (l LinuxMTD) part(name string) (MTDPart, error) {
	f, err := os.Open(filepath.Join(l.Root, "proc/mtd"))
	if err != nil {
		return MTDPart{}, err
	}
	defer f.Close()
	parts, err := ParseProcMTD(f)
	if err != nil {
		return MTDPart{}, err
	}
	var found []MTDPart
	for _, p := range parts {
		if p.Name == name {
			found = append(found, p)
		}
	}
	if len(found) != 1 {
		return MTDPart{}, fmt.Errorf("fwupdate: %d MTD partitions named %q", len(found), name)
	}
	return found[0], nil
}

// Open opens the partition named name for writing.
func (l LinuxMTD) Open(name string) (Flash, error) {
	p, err := l.part(name)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(l.Root, "dev", p.Dev), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &linuxFlash{f: f, p: p}, nil
}

// InUse: the partition is attached to UBI or mounted (mtdblockN).
func (l LinuxMTD) InUse(name string) (bool, error) {
	p, err := l.part(name)
	if err != nil {
		return false, err
	}
	num := strings.TrimPrefix(p.Dev, "mtd")
	ubis, _ := filepath.Glob(filepath.Join(l.Root, "sys/class/ubi/ubi*/mtd_num"))
	for _, u := range ubis {
		if b, err := os.ReadFile(u); err == nil && strings.TrimSpace(string(b)) == num {
			return true, nil
		}
	}
	m, err := os.ReadFile(filepath.Join(l.Root, "proc/mounts"))
	if err != nil {
		return true, err
	}
	for _, line := range strings.Split(string(m), "\n") {
		if f := strings.Fields(line); len(f) > 0 && (f[0] == "/dev/mtdblock"+num || f[0] == "/dev/"+p.Dev) {
			return true, nil
		}
	}
	return false, nil
}

type linuxFlash struct {
	f *os.File
	p MTDPart
}

func (lf *linuxFlash) Size() int64      { return lf.p.Size }
func (lf *linuxFlash) EraseSize() int64 { return lf.p.EraseSize }
func (lf *linuxFlash) Close() error     { return lf.f.Close() }

func (lf *linuxFlash) WriteAt(p []byte, off int64) (int, error) { return lf.f.WriteAt(p, off) }
func (lf *linuxFlash) ReadAt(p []byte, off int64) (int, error)  { return lf.f.ReadAt(p, off) }

// IsBad is MEMGETBADBLOCK; a NOR partition (EOPNOTSUPP) has no bad blocks.
func (lf *linuxFlash) IsBad(off int64) (bool, error) {
	o := off
	r, _, e := unix.Syscall(unix.SYS_IOCTL, lf.f.Fd(), uintptr(unix.MEMGETBADBLOCK), uintptr(unsafe.Pointer(&o)))
	if e != 0 {
		if errors.Is(e, unix.EOPNOTSUPP) {
			return false, nil
		}
		return false, e
	}
	return r != 0, nil
}

// Erase is MEMERASE of one erase block.
func (lf *linuxFlash) Erase(off int64) error {
	if off < 0 || off+lf.p.EraseSize > lf.p.Size || off > 0xffffffff {
		return fmt.Errorf("fwupdate: erase at %#x outside %s", off, lf.p.Name)
	}
	ei := struct{ start, length uint32 }{uint32(off), uint32(lf.p.EraseSize)}
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, lf.f.Fd(), uintptr(unix.MEMERASE), uintptr(unsafe.Pointer(&ei))); e != 0 {
		return e
	}
	return nil
}
