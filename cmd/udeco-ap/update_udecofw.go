// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// The self-update of udeco firmware (update.go): the release's whole image
// (udeco-fw-deco-x20-<version>.bin), flashed with the stock firmware's
// bcm_flasher (internal/fwupdate flasher.go), the way the owner's units
// have been updated by hand. The user decides (update_flash): notify, the
// default, puts a newer signed release in the event log with its link,
// and the Network app's custom firmware upgrade with that link installs
// it; auto installs it at the release check; off never installs. The
// image is downloaded to RAM only to be installed, verified (signature,
// size, SHA-256, its bootfs and rootfs), flashed, and the unit reboots.
// The A/B writer of ab.go stays off (abSlotSwitchVerified).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/fwupdate"
)

// updateKind is the bundle this build takes.
const updateKind = fwbundle.KindFirmware

// defaultUpdateFlash is update_flash's default: a new image is reported,
// and installed only when the user sends it from the Network app.
const defaultUpdateFlash = updateFlashNotify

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
	return &fwupdate.FlasherInstaller{Device: fwbundle.DeviceDecoX20, Dir: a.dev(a.o.base),
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return a.o.run.Run(ctx, a.dev(name), args...)
		},
		Reboot: func() { a.event("update: flashed; rebooting into the new image"); a.o.run.Run(a.upd.ctx, "reboot") }}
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

// updateCommit is the boot-health check of a flashed update, at the
// running image's first reply under the device key: the update to the
// running version is confirmed; one that came back on another version did
// not take, and that version is never offered again.
func (a *agent) updateCommit(running string) error {
	fi, ok := a.upd.inst.(*fwupdate.FlasherInstaller)
	if !ok {
		return nil
	}
	t, ok, err := fi.Confirm(running)
	switch {
	case t == nil:
	case ok:
		a.event(fmt.Sprintf("update: firmware %s is running and the controller answers: update confirmed", t.Version))
	default:
		a.event(fmt.Sprintf("update: firmware %s was flashed but the unit came back on %s: not offered again", t.Version, running))
	}
	return err
}

// updateBlocked: nothing but the updater's own lock holds a firmware
// update back.
func (a *agent) updateBlocked() error { return nil }

// updateTrialTick: bcm_flasher keeps no way back, so a flashed image that
// boots is not reverted; its confirmation waits for the controller
// (updateCommit), and the rescue SSH opens without one.
func (a *agent) updateTrialTick() {}
