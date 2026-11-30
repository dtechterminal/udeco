// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// The writer erases the whole partition, skips bad blocks, pads the last
// block with 0xFF, reads every block back, and hashes what it read.
func TestWritePartition(t *testing.T) {
	const eb = 4096
	data := make([]byte, 5*eb+100)
	for i := range data {
		data[i] = byte(i % 251)
	}
	f := newFakeFlash(10*eb, eb)
	f.bad[2*eb] = true
	f.bad[5*eb] = true
	sum, err := WritePartition(context.Background(), f, bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if want := sha256.Sum256(data); sum != hex.EncodeToString(want[:]) {
		t.Errorf("read-back hash %s", sum)
	}
	if f.erases != 8 || f.writes != 6 {
		t.Errorf("%d erases, %d writes; want 8 (every good block) and 6", f.erases, f.writes)
	}
	// the data in the good blocks, in order; the bad blocks untouched
	var got []byte
	for off := int64(0); off < 10*eb; off += eb {
		blk := f.data[off : off+eb]
		if f.bad[off] {
			if blk[0] != 0x5a {
				t.Errorf("bad block %#x was written", off)
			}
			continue
		}
		got = append(got, blk...)
	}
	if !bytes.Equal(got[:len(data)], data) {
		t.Error("data not laid out over the good blocks in order")
	}
	for i, b := range got[len(data):] {
		if b != 0xff {
			t.Fatalf("byte %d after the data is %#x, want 0xff (erased)", len(data)+i, b)
		}
	}

	// a block that reads back wrong stops the write
	f = newFakeFlash(10*eb, eb)
	f.flaky = 3 * eb
	if _, err := WritePartition(context.Background(), f, bytes.NewReader(data), int64(len(data))); err == nil || !strings.Contains(err.Error(), "read-back") {
		t.Errorf("flaky block: %v", err)
	}
	// too many bad blocks
	f = newFakeFlash(6*eb, eb)
	f.bad[0] = true
	if _, err := WritePartition(context.Background(), f, bytes.NewReader(data), int64(len(data))); err == nil {
		t.Error("data larger than the good blocks fit")
	}
	// larger than the partition, an erase that fails, a cancelled write
	if _, err := WritePartition(context.Background(), newFakeFlash(2*eb, eb), bytes.NewReader(data), int64(len(data))); err == nil {
		t.Error("data larger than the partition fit")
	}
	f = newFakeFlash(10*eb, eb)
	f.eraseFailAt = eb
	if _, err := WritePartition(context.Background(), f, bytes.NewReader(data), int64(len(data))); err == nil {
		t.Error("a failed erase was not an error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := WritePartition(ctx, newFakeFlash(10*eb, eb), bytes.NewReader(data), int64(len(data))); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

// The A/B path (only reached with abSlotSwitchVerified): the image's
// rootfs and bootfs land in the inactive slot's partitions, read back to
// the manifest's hashes, the trial is recorded and the slot switched; an
// active slot's partition, or one in use, is never written. The trial is
// committed by the running version's first reply under the device key,
// and reverted when that has not come in TrialWindow.
func TestFirmwareFlash(t *testing.T) {
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 5)
	img := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(img, b.payload, 0o600)
	_, bSize, _, rSize, _ := fwbundle.Regions(fwbundle.DeviceDecoX20)
	const eb = 128 << 10
	newMTD := func() *fakeMTD {
		return &fakeMTD{parts: map[string]*fakeFlash{
			"bootfs_update": newFakeFlash((bSize/eb+2)*eb, eb), "rootfs_update": newFakeFlash((rSize/eb+3)*eb, eb),
			"bootfs": newFakeFlash((bSize/eb+2)*eb, eb), "rootfs": newFakeFlash((rSize/eb+3)*eb, eb),
		}, inUse: map[string]bool{}}
	}
	mtd := newMTD()
	mtd.parts["rootfs_update"].bad[eb] = true
	slots := &fakeSlots{boot: "bootfs_update", root: "rootfs_update"}
	rebooted := 0
	fi := &FirmwareInstaller{Device: fwbundle.DeviceDecoX20, Dir: t.TempDir(), MTD: mtd, Slots: slots, Flash: true, Reboot: func() { rebooted++ }}
	r, err := fi.flash(context.Background(), b.m, img)
	if err != nil || r.State != StateInstalled || slots.switched != 1 || rebooted != 1 {
		t.Fatalf("%+v, %v; switched %d, rebooted %d", r, err, slots.switched, rebooted)
	}
	for _, n := range []string{"bootfs", "rootfs"} {
		if f := mtd.parts[n]; f.erases != 0 || f.writes != 0 {
			t.Errorf("the active %s was written", n)
		}
	}
	if tr, _ := ReadFirmwareTrial(fi.Dir); tr == nil || tr.Version != "v0.5.0" {
		t.Errorf("trial %+v", tr)
	}
	// a second update waits for the trial
	if _, err := fi.flash(context.Background(), b.m, img); !errors.Is(err, ErrBusy) {
		t.Errorf("during a trial: %v", err)
	}
	// boot health: the old version runs (CFE fell back): the record goes, nothing is committed
	if tr, err := fi.commit("v0.4.0"); tr != nil || err != nil || slots.committed != 0 || fileExists(filepath.Join(fi.Dir, FirmwareTrialFile)) {
		t.Errorf("fallback: %v %v committed %d", tr, err, slots.committed)
	}
	// the new version answered: committed
	os.WriteFile(filepath.Join(fi.Dir, FirmwareTrialFile), []byte("version v0.5.0\n"), 0o600)
	if tr, err := fi.commit("v0.5.0"); tr == nil || err != nil || slots.committed != 1 {
		t.Errorf("commit: %v %v %d", tr, err, slots.committed)
	}
	// no reply within the window: reverted and rebooted
	os.WriteFile(filepath.Join(fi.Dir, FirmwareTrialFile), []byte("version v0.5.0\n"), 0o600)
	if done, _ := fi.trialExpired("v0.5.0", TrialWindow-time.Second); done {
		t.Error("reverted inside the window")
	}
	if done, err := fi.trialExpired("v0.5.0", TrialWindow); !done || err != nil || slots.reverted != 1 || rebooted != 2 {
		t.Errorf("expired: %v %v reverted %d rebooted %d", done, err, slots.reverted, rebooted)
	}

	// refusals: an active slot's name, a partition in use, a failed switch
	for name, c := range map[string]struct {
		slots *fakeSlots
		inUse string
	}{
		"active rootfs":  {&fakeSlots{boot: "bootfs_update", root: "rootfs"}, ""},
		"active bootfs":  {&fakeSlots{boot: "bootfs", root: "rootfs_update"}, ""},
		"in use":         {&fakeSlots{boot: "bootfs_update", root: "rootfs_update"}, "rootfs_update"},
		"switch refused": {&fakeSlots{boot: "bootfs_update", root: "rootfs_update", switchErr: ErrSlotUnproven}, ""},
	} {
		m := newMTD()
		if c.inUse != "" {
			m.inUse[c.inUse] = true
		}
		fi := &FirmwareInstaller{Device: fwbundle.DeviceDecoX20, Dir: t.TempDir(), MTD: m, Slots: c.slots, Flash: true}
		if r, err := fi.flash(context.Background(), b.m, img); err == nil || r.State != StateRefused {
			t.Errorf("%s: %+v, %v", name, r, err)
		}
		for _, n := range []string{"bootfs", "rootfs"} {
			if m.parts[n].writes != 0 {
				t.Errorf("%s: the active %s was written", name, n)
			}
		}
		if fileExists(filepath.Join(fi.Dir, FirmwareTrialFile)) {
			t.Errorf("%s: a trial is recorded", name)
		}
	}
	// the unproven selection refuses everything
	fi = &FirmwareInstaller{Device: fwbundle.DeviceDecoX20, Dir: t.TempDir(), MTD: newMTD(), Slots: UnprovenSlots{}, Flash: true}
	if _, err := fi.flash(context.Background(), b.m, img); !errors.Is(err, ErrSlotUnproven) {
		t.Errorf("unproven slots: %v", err)
	}
}

func TestParseProcMTD(t *testing.T) {
	in := "dev:    size   erasesize  name\nmtd0: 03200000 00020000 \"rootfs\"\nmtd1: 03200000 00020000 \"rootfs_update\"\nmtd8: 01000000 00020000 \"misc1\"\n"
	ps, err := ParseProcMTD(strings.NewReader(in))
	if err != nil || len(ps) != 3 || ps[1] != (MTDPart{Dev: "mtd1", Size: 0x3200000, EraseSize: 0x20000, Name: "rootfs_update"}) {
		t.Errorf("%+v, %v", ps, err)
	}
	if _, err := ParseProcMTD(strings.NewReader("mtd0: zz 00020000 \"x\"\n")); err == nil {
		t.Error("a bad size parsed")
	}
}
