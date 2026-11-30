// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// The self-update of udeco firmware (update.go): the release's whole image
// (udeco-fw-deco-x20-<version>.bin). The A/B writer (internal/fwupdate
// ab.go) is gated on abSlotSwitchVerified: until CFE's slot selection is
// proven on a bench unit, the signed manifest is verified and the update
// reported ("update <version> available: flash via CFE recovery"); the
// image is not downloaded (in /tmp, ramfs, it would hold RAM until
// reboot) and nothing is written to flash.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/fwupdate"
)

// updateKind is the bundle this build takes.
const updateKind = fwbundle.KindFirmware

// updateRefuseOthers: false, as on stock firmware: an upgrade command for
// anything but a udeco bundle (the UI's normal upgrade, the controller's
// nightly auto-upgrade: Ubiquiti's image for the reported model) gets the
// faked upgrade (session.go): nothing is downloaded, the offered version
// is reported from then on and a reboot is faked. Refusing it kept the
// reported version below the controller's firmware feed, so the Network
// app offered the upgrade for good and auto-upgrade sent it every night
// (Network 11.1.61, rc.7 as U6MP: firmware-design.md section 8).
const updateRefuseOthers = false

// buildInfoFile is the image's build record (tools/deco-fw/build.sh).
const buildInfoFile = "/etc/udeco/build"

func (a *agent) updateInstaller() fwupdate.Installer {
	return &fwupdate.FirmwareInstaller{Device: fwbundle.DeviceDecoX20, Dir: a.dev(a.o.base),
		MTD: fwupdate.LinuxMTD{Root: a.o.root}, Slots: fwupdate.UnprovenSlots{}, Flash: a.cfg.updateFlash(),
		Reboot: func() { a.event("update: rebooting into the new slot"); a.o.run.Run(a.upd.ctx, "reboot") }}
}

// runningVersion is the image's version, from its build record.
func (a *agent) runningVersion() (string, error) {
	if v := a.o.update.version; v != "" {
		return v, nil
	}
	b, err := os.ReadFile(a.dev(buildInfoFile))
	if err != nil {
		return "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "version="); ok {
			if _, err := fwbundle.ParseVersion(v); err != nil {
				return "", fmt.Errorf("%s: not a release image (version %q)", buildInfoFile, v)
			}
			return v, nil
		}
	}
	return "", errors.New(buildInfoFile + ": no version")
}

// updateCommit is the boot-health commit of a firmware trial (a no-op
// while the A/B switch is unproven: no trial is ever written).
func (a *agent) updateCommit(running string) error {
	fi, ok := a.upd.inst.(*fwupdate.FirmwareInstaller)
	if !ok {
		return nil
	}
	t, err := fi.Commit(running)
	if err == nil && t != nil {
		a.event(fmt.Sprintf("update: firmware %s committed: its first reply under the device key came", t.Version))
	}
	return err
}

// updateBlocked: nothing but the updater's own lock holds a firmware
// update back.
func (a *agent) updateBlocked() error { return nil }

// updateTrialTick reverts a firmware trial that had no reply under the
// device key within its window (a no-op while the A/B switch is unproven).
func (a *agent) updateTrialTick() {
	fi, ok := a.upd.inst.(*fwupdate.FirmwareInstaller)
	if !ok || a.upd.authAt.Load() != 0 {
		return
	}
	v, err := a.runningVersion()
	if err != nil {
		return
	}
	up, err := readUptime(a.o.root)
	if err != nil {
		return
	}
	if done, err := fi.TrialExpired(v, time.Duration(up*float64(time.Second))); done || err != nil {
		a.event(fmt.Sprintf("update: firmware trial of %s: no reply under the device key in %s: reverted (%v)", v, fwupdate.TrialWindow, err))
	}
}
