// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// abSlotSwitchVerified gates every on-unit flash write of a firmware
// update. The writer below is complete and tested against a fake MTD, but
// how CFE picks the slot it boots (image or image_update) is unproven on
// hardware (docs/deco/firmware-design.md section 8, open question 1): a
// slot flag written the wrong way is a brick. While this is false, a
// firmware update's signed manifest is verified and the update reported
// for a CFE recovery flash; the image is not downloaded (it would only
// hold RAM until reboot) and nothing is written to flash. Set it to true
// only with a Slots implementation measured on a bench unit.
const abSlotSwitchVerified = false

// SlotSwitchVerified is abSlotSwitchVerified, for the agent's reports.
func SlotSwitchVerified() bool { return abSlotSwitchVerified }

// Flash is one MTD partition, written by erase block.
type Flash interface {
	Size() int64
	EraseSize() int64
	// IsBad reports whether the erase block at off is marked bad.
	IsBad(off int64) (bool, error)
	// Erase erases the erase block at off.
	Erase(off int64) error
	WriteAt(p []byte, off int64) (int, error)
	ReadAt(p []byte, off int64) (int, error)
	Close() error
}

// MTD opens partitions by name (/proc/mtd's names).
type MTD interface {
	Open(name string) (Flash, error)
	// InUse reports whether the partition is mounted or attached (UBI):
	// one the running system reads, never written.
	InUse(name string) (bool, error)
}

// Slots is CFE's A/B selection: the partitions of the slot that did not
// boot, the switch that makes it boot next, and the commit that keeps
// the booted slot. No implementation exists until a bench unit shows how
// CFE chooses (UnprovenSlots).
type Slots interface {
	Inactive() (bootfs, rootfs string, err error)
	Switch() error
	Commit() error
	Revert() error
}

// ErrSlotUnproven: CFE's slot selection is not known.
var ErrSlotUnproven = errors.New("fwupdate: CFE's A/B slot selection is unproven on hardware (firmware-design.md section 8)")

// UnprovenSlots refuses everything.
type UnprovenSlots struct{}

func (UnprovenSlots) Inactive() (string, string, error) { return "", "", ErrSlotUnproven }
func (UnprovenSlots) Switch() error                     { return ErrSlotUnproven }
func (UnprovenSlots) Commit() error                     { return ErrSlotUnproven }
func (UnprovenSlots) Revert() error                     { return ErrSlotUnproven }

// The stock names of the active slot's partitions (the owner's firmware
// plan, section 6): never written by the A/B writer, whatever Slots says.
var activeNames = []string{"bootfs", "rootfs", "image", "nvram", "misc1", "data"}

// WritePartition writes data (size bytes) to f the way CFE and mtd write
// lay an image on NAND: every good erase block of the partition is
// erased, the data goes into the good blocks in order (bad blocks are
// skipped), the last block padded with 0xFF, and each block written is
// read back and compared. The whole partition is erased, so nothing of an
// older image is left after the new one for UBI or JFFS2 to find. It
// returns the SHA-256 of the data read back.
func WritePartition(ctx context.Context, f Flash, data io.ReaderAt, size int64) (string, error) {
	eb := f.EraseSize()
	if eb <= 0 || f.Size() <= 0 || f.Size()%eb != 0 {
		return "", fmt.Errorf("fwupdate: partition of %d bytes, erase block %d", f.Size(), eb)
	}
	if size > f.Size() {
		return "", fmt.Errorf("fwupdate: %d bytes do not fit a %d-byte partition", size, f.Size())
	}
	buf, back := make([]byte, eb), make([]byte, eb)
	h := sha256.New()
	var done int64
	for off := int64(0); off < f.Size(); off += eb {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		bad, err := f.IsBad(off)
		if err != nil {
			return "", fmt.Errorf("fwupdate: bad-block check at %#x: %w", off, err)
		}
		if bad {
			continue
		}
		if err := f.Erase(off); err != nil {
			return "", fmt.Errorf("fwupdate: erase at %#x: %w", off, err)
		}
		if done >= size {
			continue
		}
		n := min(eb, size-done)
		if _, err := data.ReadAt(buf[:n], done); err != nil && !(errors.Is(err, io.EOF) && done+n == size) {
			return "", fmt.Errorf("fwupdate: reading the image at %d: %w", done, err)
		}
		for i := n; i < eb; i++ {
			buf[i] = 0xff
		}
		if _, err := f.WriteAt(buf, off); err != nil {
			return "", fmt.Errorf("fwupdate: write at %#x: %w", off, err)
		}
		if _, err := f.ReadAt(back, off); err != nil {
			return "", fmt.Errorf("fwupdate: read-back at %#x: %w", off, err)
		}
		if !bytes.Equal(back, buf) {
			return "", fmt.Errorf("fwupdate: read-back at %#x differs from what was written", off)
		}
		h.Write(back[:n])
		done += n
	}
	if done < size {
		return "", fmt.Errorf("fwupdate: only %d of %d bytes fit the partition's good blocks", done, size)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// FirmwareTrialFile (in the agent's directory) is a firmware update
// written to the inactive slot and switched to, until its first reply
// under the device key commits it.
const FirmwareTrialFile = "fw-trial"

// FirmwareInstaller is the udeco firmware's installer. While
// abSlotSwitchVerified is false (or Flash is off) it takes nothing: it is
// a Reporter, so the Updater never downloads the image, and the result
// says to flash it through CFE recovery.
type FirmwareInstaller struct {
	Device string
	Dir    string // the agent's directory (the trial record)
	MTD    MTD
	Slots  Slots
	// Flash is update_flash auto.
	Flash bool
	// Reboot is asked for after a switch (nil: the result says so).
	Reboot func()
}

// writes: whether the installer writes flash at all.
func (fi *FirmwareInstaller) writes() bool { return abSlotSwitchVerified && fi.Flash }

// cfeResult is the report of an update the unit does not write itself.
func cfeResult(m *fwbundle.Manifest) Result {
	return Result{State: StateAvailable, Version: m.Version,
		Msg: fmt.Sprintf("update %s available: flash via CFE recovery (%s, sha256 %s, signature verified; not kept on the unit: on-unit A/B writes stay off until CFE's slot selection is proven)",
			m.Version, m.Image.Name, m.Image.SHA256)}
}

// ReportOnly (Reporter): while the installer writes no flash, a verified
// manifest is reported for a CFE flash and the image is never downloaded.
func (fi *FirmwareInstaller) ReportOnly(m *fwbundle.Manifest, _ string) (Result, bool) {
	if fi.writes() || m.Kind != fwbundle.KindFirmware {
		return Result{}, false
	}
	return cfeResult(m), true
}

// Install writes the image to the inactive slot and switches (only with
// abSlotSwitchVerified and Flash). Otherwise nothing is kept: a payload
// handed over anyway is removed (it would hold RAM until reboot) and the
// update is reported for a CFE flash.
func (fi *FirmwareInstaller) Install(ctx context.Context, m *fwbundle.Manifest, path string) (Result, error) {
	if m.Kind != fwbundle.KindFirmware {
		return refused(m.Version, fmt.Errorf("%w: %s is not a firmware bundle", fwbundle.ErrKind, m.Image.Name))
	}
	if !fi.writes() {
		os.Remove(path)
		return cfeResult(m), nil
	}
	return fi.flash(ctx, m, path)
}

// flash writes the image's bootfs and rootfs to the inactive slot, reads
// them back, records the trial and switches the slot. Every step refuses
// rather than guesses.
func (fi *FirmwareInstaller) flash(ctx context.Context, m *fwbundle.Manifest, path string) (Result, error) {
	if fi.MTD == nil || fi.Slots == nil {
		return refused(m.Version, errors.New("fwupdate: no MTD or slot selection"))
	}
	if t, _ := ReadFirmwareTrial(fi.Dir); t != nil {
		return refused(m.Version, fmt.Errorf("%w: the firmware trial of %s has not committed", ErrBusy, t.Version))
	}
	bootName, rootName, err := fi.Slots.Inactive()
	if err != nil {
		return refused(m.Version, err)
	}
	for _, n := range []string{bootName, rootName} {
		for _, a := range activeNames {
			if n == a {
				return refused(m.Version, fmt.Errorf("fwupdate: %s is an active slot's partition: never written", n))
			}
		}
		if busy, err := fi.MTD.InUse(n); err != nil || busy {
			return refused(m.Version, fmt.Errorf("fwupdate: %s is in use (mounted or attached): never written (%v)", n, err))
		}
	}
	bOff, bSize, rOff, rSize, err := fwbundle.Regions(fi.Device)
	if err != nil {
		return refused(m.Version, err)
	}
	img, err := os.Open(path)
	if err != nil {
		return refused(m.Version, err)
	}
	defer img.Close()
	for _, w := range []struct {
		part      string
		off, size int64
		want      string
	}{
		{rootName, rOff, rSize, m.Rootfs.SHA256},
		{bootName, bOff, bSize, m.BootfsSHA256},
	} {
		f, err := fi.MTD.Open(w.part)
		if err != nil {
			return refused(m.Version, err)
		}
		got, err := WritePartition(ctx, f, io.NewSectionReader(img, w.off, w.size), w.size)
		f.Close()
		if err == nil && got != w.want {
			err = fmt.Errorf("%w: %s read back as %s, the manifest has %s", fwbundle.ErrHash, w.part, got, w.want)
		}
		if err != nil {
			return refused(m.Version, err)
		}
	}
	rec := []byte("version " + m.Version + "\n")
	tp := filepath.Join(fi.Dir, FirmwareTrialFile)
	if err := atomicfile.Write(tp, tp+".tmp", rec, 0o600); err != nil {
		return refused(m.Version, err)
	}
	if err := fi.Slots.Switch(); err != nil {
		os.Remove(tp)
		return refused(m.Version, err)
	}
	if fi.Reboot != nil {
		fi.Reboot()
	}
	return Result{State: StateInstalled, Version: m.Version, Path: path,
		Msg: fmt.Sprintf("update %s written to %s and %s, read back and switched to: rebooting into it", m.Version, rootName, bootName)}, nil
}

// ReadFirmwareTrial is dir's firmware trial (nil: none).
func ReadFirmwareTrial(dir string) (*Trial, error) {
	kv, err := readKV(filepath.Join(dir, FirmwareTrialFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &Trial{Version: kv["version"]}, nil
}

// Commit is the boot-health commit: the running version's first reply
// under the device key keeps the slot it booted from. A trial of another
// version (the unit came back on the old slot) is reverted.
func (fi *FirmwareInstaller) Commit(running string) (*Trial, error) {
	if !abSlotSwitchVerified {
		return nil, nil // no trial is ever written
	}
	return fi.commit(running)
}

func (fi *FirmwareInstaller) commit(running string) (*Trial, error) {
	t, err := ReadFirmwareTrial(fi.Dir)
	if t == nil || err != nil {
		return nil, err
	}
	tp := filepath.Join(fi.Dir, FirmwareTrialFile)
	if c, err := fwbundle.CompareVersions(t.Version, running); err != nil || c != 0 {
		// CFE fell back (or the switch never took): the old slot runs
		os.Remove(tp)
		return nil, nil
	}
	if err := fi.Slots.Commit(); err != nil {
		return nil, err
	}
	return t, os.Remove(tp)
}

// TrialExpired is the boot-health check: a trial of the running version
// that has had no reply under the device key for TrialWindow of uptime is
// reverted (the slot switched back) and the unit rebooted.
func (fi *FirmwareInstaller) TrialExpired(running string, uptime time.Duration) (bool, error) {
	if !abSlotSwitchVerified {
		return false, nil
	}
	return fi.trialExpired(running, uptime)
}

func (fi *FirmwareInstaller) trialExpired(running string, uptime time.Duration) (bool, error) {
	t, err := ReadFirmwareTrial(fi.Dir)
	if t == nil || err != nil || uptime < TrialWindow {
		return false, err
	}
	if c, err := fwbundle.CompareVersions(t.Version, running); err != nil || c != 0 {
		return false, nil
	}
	if err := fi.Slots.Revert(); err != nil {
		return false, err
	}
	os.Remove(filepath.Join(fi.Dir, FirmwareTrialFile))
	if fi.Reboot != nil {
		fi.Reboot()
	}
	return true, nil
}
