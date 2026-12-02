// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/atomicfile"
	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// FlasherInstaller is udeco firmware's installer on the Deco X20: the
// stock firmware's own bcm_flasher writes the image to the slot that did
// not boot and makes the bootloader boot it next, as the stock updater
// does (it bumps CFE's image sequence; the owner's units have been
// updated this way, by hand, since 2026-12-01). udeco writes no flash
// itself and switches no slot (ab.go's own writer stays off).
//
// After the flash a trial record (FirmwareTrialFile, "version vX.Y.Z") is
// written and the unit reboots. The new image's agent removes it at its
// first reply under the device key (Commit) and logs the update. A unit
// that comes back on another version (the flash did not take) logs that
// and records the version as failed (FailedFile): no check offers it
// again. bcm_flasher keeps no way back by itself: a new image that boots
// but never reaches the controller stays (the rescue SSH, recovery mode).
type FlasherInstaller struct {
	Device string
	Dir    string // the agent's directory (the trial and failed records)
	// Run runs bcm_flasher (its combined output). nil: the unit's.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Flasher is bcm_flasher's path (FlasherPath when empty).
	Flasher string
	// Reboot is asked for after a flash (nil: the result says so).
	Reboot func()
}

// FlasherPath is the stock firmware's bcm_flasher.
const FlasherPath = "/sbin/bcm_flasher"

// flasherDone is what bcm_flasher prints when the whole image is written.
const flasherDone = "Image flash complete"

// flasherTimeout bounds one bcm_flasher run (about 25 MB of NAND).
const flasherTimeout = 10 * time.Minute

// ErrFlasher: bcm_flasher failed or did not say it finished.
var ErrFlasher = errors.New("fwupdate: bcm_flasher did not complete")

// Install flashes a verified image (CheckContents already held it to its
// manifest, the Updater's payload) and reboots into it.
func (fi *FlasherInstaller) Install(ctx context.Context, m *fwbundle.Manifest, path string) (Result, error) {
	defer os.Remove(path) // RAM: written or not, it is not kept
	if m.Kind != fwbundle.KindFirmware {
		return refused(m.Version, fmt.Errorf("%w: %s is not a firmware bundle", fwbundle.ErrKind, m.Image.Name))
	}
	if t, _ := ReadFirmwareTrial(fi.Dir); t != nil {
		return refused(m.Version, fmt.Errorf("%w: the update to %s has not been confirmed yet", ErrBusy, t.Version))
	}
	if err := m.CheckContents(path); err != nil {
		return refused(m.Version, err)
	}
	size, off, err := fwbundle.FlasherArgs(fi.Device)
	if err != nil {
		return refused(m.Version, err)
	}
	if st, err := os.Stat(path); err != nil || st.Size() < off+size {
		return refused(m.Version, fmt.Errorf("%w: %s is shorter than the flashed range", fwbundle.ErrSize, m.Image.Name))
	}
	flasher := fi.Flasher
	if flasher == "" {
		flasher = FlasherPath
	}
	run := fi.Run
	if run == nil {
		run = runCombined
	}
	// the trial is recorded first: a unit that reboots in the middle of
	// the flash still says on its next boot that an update was tried
	tp := filepath.Join(fi.Dir, FirmwareTrialFile)
	if err := atomicfile.Write(tp, tp+".tmp", []byte("version "+m.Version+"\n"), 0o600); err != nil {
		return refused(m.Version, err)
	}
	fctx, cancel := context.WithTimeout(ctx, flasherTimeout)
	defer cancel()
	out, err := run(fctx, flasher, path, strconv.FormatInt(size, 10), strconv.FormatInt(off, 10))
	if err != nil || !strings.Contains(string(out), flasherDone) {
		os.Remove(tp)
		return refused(m.Version, fmt.Errorf("%w (%v): %s", ErrFlasher, err, lastLine(out)))
	}
	if fi.Reboot != nil {
		fi.Reboot()
	}
	return Result{State: StateInstalled, Version: m.Version,
		Msg: fmt.Sprintf("update %s flashed (bcm_flasher: %q): rebooting into it", m.Version, flasherDone)}, nil
}

// Confirm is the boot-health check of a flashed update, at the running
// image's first reply under the device key: the trial of the running
// version is confirmed (ok); one of another version did not take, and
// that version is recorded as failed. nil, nil: no trial.
func (fi *FlasherInstaller) Confirm(running string) (t *Trial, ok bool, err error) {
	t, err = ReadFirmwareTrial(fi.Dir)
	if t == nil || err != nil {
		return nil, false, err
	}
	tp := filepath.Join(fi.Dir, FirmwareTrialFile)
	c, cerr := fwbundle.CompareVersions(t.Version, running)
	if cerr == nil && c == 0 {
		return t, true, os.Remove(tp)
	}
	fp := filepath.Join(fi.Dir, FailedFile)
	if err := atomicfile.Write(fp, fp+".tmp", []byte(t.Version+"\n"), 0o600); err != nil {
		return t, false, err
	}
	return t, false, os.Remove(tp)
}

// runCombined runs a command and returns its combined output.
func runCombined(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

// lastLine is the last non-empty line of a tool's output, for a refusal.
func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
