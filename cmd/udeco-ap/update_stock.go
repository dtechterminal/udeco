// SPDX-License-Identifier: GPL-2.0-or-later

//go:build !udecofw

package main

// The self-update of a unit kept on stock firmware (update.go): the
// release's agent gzip (udeco-ap-deco-x20-armv7.gz), staged next to the
// running agent for the launcher deploy/deco-ap.sh writes, which swaps it
// in with the agent stopped, keeps the previous agent, and rolls back when
// the new one has no reply under the device key within 10 min of the
// boot, or needs a 4th start (internal/fwupdate agent.go has the files).

import (
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/dtechterminal/udeco/internal/fwbundle"
	"github.com/dtechterminal/udeco/internal/fwupdate"
)

// updateKind is the bundle this build takes.
const updateKind = fwbundle.KindAgent

// defaultUpdateFlash is update_flash's default: an agent update installs
// itself (the launcher rolls a bad one back).
const defaultUpdateFlash = updateFlashAuto

// updateRefuseOthers: an upgrade command for anything but a udeco bundle
// gets the faked upgrade (session.go), as before the updater: TP-Link's
// firmware is not touched either way.
const updateRefuseOthers = false

// updateMinFree is what the staging leaves free on /tp_data
// (deploy/deco-ap.sh MIN_FREE_KB).
const updateMinFree = 1 << 20

func (a *agent) updateInstaller() fwupdate.Installer {
	return &fwupdate.AgentInstaller{Dir: a.dev(a.o.base), FreeSpace: a.o.update.free, MinFree: updateMinFree}
}

// runningVersion is the agent's release version: the module version Go
// stamps from the release tag (the CI builds tags with their history).
// A development build ("(devel)", a pseudo-version of a dirty tree)
// takes no update.
func (a *agent) runningVersion() (string, error) {
	if v := a.o.update.version; v != "" {
		return v, nil
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "", errors.New("no build information in the binary")
	}
	v := bi.Main.Version
	if _, err := fwbundle.ParseVersion(v); err != nil {
		return "", fmt.Errorf("not a release build (module version %q)", v)
	}
	return v, nil
}

// updateCommit ends the launcher's trial of the running version.
func (a *agent) updateCommit(running string) error {
	t, err := fwupdate.Commit(a.dev(a.o.base), running)
	if err == nil && t != nil {
		a.event(fmt.Sprintf("update: %s committed: its first reply under the device key came (the launcher keeps the previous agent as %s)", t.Version, t.Prev))
	}
	return err
}

// updateBlocked: an agent staged for the launcher or on trial waits.
func (a *agent) updateBlocked() error {
	dir := a.dev(a.o.base)
	if fwupdate.Staged(dir) {
		return errors.New("an agent update is staged for the launcher")
	}
	if t, _ := fwupdate.ReadTrial(dir); t != nil {
		return fmt.Errorf("the trial of %s has not had a reply under the device key yet", t.Version)
	}
	return nil
}

// updateTrialTick: the launcher watches an agent's trial.
func (a *agent) updateTrialTick() {}
