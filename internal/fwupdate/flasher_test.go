// SPDX-License-Identifier: GPL-2.0-or-later

package fwupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/fwbundle"
)

// fakeFlasher records bcm_flasher runs and answers with out (and err).
type fakeFlasher struct {
	out   string
	err   error
	calls [][]string
}

func (f *fakeFlasher) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	return []byte(f.out), f.err
}

func flasherRig(t *testing.T, out string, err error) (*FlasherInstaller, *fakeFlasher, *int) {
	t.Helper()
	ff := &fakeFlasher{out: out, err: err}
	reboots := 0
	return &FlasherInstaller{Device: "deco-x20", Dir: t.TempDir(), Run: ff.run, Reboot: func() { reboots++ }}, ff, &reboots
}

// A verified image goes to bcm_flasher with the X20's size and offset (the
// ones used by hand); its "Image flash complete" records the trial and
// reboots; the payload leaves RAM.
func TestFlasherInstalls(t *testing.T) {
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 3)
	fi, ff, reboots := flasherRig(t, "Flash image burner\nImage flash complete, you may reboot the board\n", nil)
	p := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(p, b.payload, 0o600)
	r, err := fi.Install(context.Background(), b.m, p)
	if err != nil || r.State != StateInstalled || r.Version != "v0.5.0" {
		t.Fatalf("%+v, %v", r, err)
	}
	if len(ff.calls) != 1 || strings.Join(ff.calls[0], " ") != FlasherPath+" "+p+" 26607636 6164" {
		t.Errorf("bcm_flasher runs: %q", ff.calls)
	}
	if *reboots != 1 {
		t.Errorf("%d reboots, want 1", *reboots)
	}
	if tr, _ := ReadFirmwareTrial(fi.Dir); tr == nil || tr.Version != "v0.5.0" {
		t.Errorf("trial %+v, want v0.5.0", tr)
	}
	if fileExists(p) {
		t.Error("the image stayed in RAM")
	}
	// a second update before this one is confirmed is refused
	p2 := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(p2, b.payload, 0o600)
	if _, err := fi.Install(context.Background(), b.m, p2); !errors.Is(err, ErrBusy) || len(ff.calls) != 1 {
		t.Errorf("second install: %v, %d runs", err, len(ff.calls))
	}
}

// bcm_flasher failing, or ending without its completion line, is a
// refusal: no trial, no reboot.
func TestFlasherFails(t *testing.T) {
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 3)
	for name, tc := range map[string]struct {
		out string
		err error
	}{
		"exit status":     {"Flash image burner\n", errors.New("exit status 1")},
		"no completion":   {"Flash image burner\nwriting...\n", nil},
		"usage, no image": {"Flash image burner, usage: bcm_flasher ...\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			fi, ff, reboots := flasherRig(t, tc.out, tc.err)
			p := filepath.Join(t.TempDir(), b.name)
			os.WriteFile(p, b.payload, 0o600)
			r, err := fi.Install(context.Background(), b.m, p)
			if !errors.Is(err, ErrFlasher) || r.State != StateRefused || len(ff.calls) != 1 || *reboots != 0 {
				t.Errorf("%+v, %v, %d runs, %d reboots", r, err, len(ff.calls), *reboots)
			}
			if tr, _ := ReadFirmwareTrial(fi.Dir); tr != nil {
				t.Error("a trial was recorded for a failed flash")
			}
		})
	}
}

// An image that does not match its manifest never reaches bcm_flasher.
func TestFlasherRefusesBadImage(t *testing.T) {
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 3)
	fi, ff, _ := flasherRig(t, "Image flash complete\n", nil)
	bad := append([]byte(nil), b.payload...)
	bad[len(bad)/2] ^= 1
	p := filepath.Join(t.TempDir(), b.name)
	os.WriteFile(p, bad, 0o600)
	if _, err := fi.Install(context.Background(), b.m, p); err == nil || len(ff.calls) != 0 {
		t.Errorf("a changed image: %v, %d runs", err, len(ff.calls))
	}
}

// Confirm: the running version is the trial's (confirmed, the record
// goes), or not (the flash did not take: the version is recorded as
// failed and never offered again).
func TestFlasherConfirm(t *testing.T) {
	fi, _, _ := flasherRig(t, "", nil)
	if tr, ok, err := fi.Confirm("v0.5.0"); tr != nil || ok || err != nil {
		t.Errorf("no trial: %+v %v %v", tr, ok, err)
	}
	tp := filepath.Join(fi.Dir, FirmwareTrialFile)
	os.WriteFile(tp, []byte("version v0.5.0\n"), 0o600)
	if tr, ok, err := fi.Confirm("v0.5.0"); tr == nil || !ok || err != nil || fileExists(tp) {
		t.Errorf("confirmed: %+v %v %v", tr, ok, err)
	}
	if FailedVersion(fi.Dir) != "" {
		t.Error("a confirmed update was recorded as failed")
	}
	os.WriteFile(tp, []byte("version v0.6.0\n"), 0o600)
	if tr, ok, err := fi.Confirm("v0.5.0"); tr == nil || ok || err != nil || fileExists(tp) {
		t.Errorf("did not take: %+v %v %v", tr, ok, err)
	}
	if f := FailedVersion(fi.Dir); f != "v0.6.0" {
		t.Errorf("failed version %q, want v0.6.0", f)
	}
}

// udeco firmware's default, update_flash notify: the release check
// reports a newer image with its link and downloads nothing; the user's
// upgrade command with that link installs it (bcm_flasher, reboot).
func TestNotifyThenInstallOnCommand(t *testing.T) {
	g := newFakeGitHub(t)
	k := newTestKey(t)
	b := firmwareBundle(t, k, "v0.5.0", 5)
	g.release("v0.5.0", b)
	fi, ff, reboots := flasherRig(t, "Image flash complete, you may reboot the board\n", nil)
	u := g.updater(t, k, fwbundle.KindFirmware, "v0.4.0", fi)
	u.o.Flash, u.o.InstallOnCommand = false, true
	r, err := u.Check(context.Background())
	link := "https://" + WebHost + "/" + testRepo + "/releases/download/v0.5.0/" + b.name
	if err != nil || r.State != StateAvailable || !strings.Contains(r.Msg, "custom firmware upgrade from") || len(ff.calls) != 0 {
		t.Fatalf("release check: %+v, %v, %d flashes", r, err, len(ff.calls))
	}
	if !strings.Contains(r.Msg, b.name) {
		t.Errorf("the report has no link to the image: %s", r.Msg)
	}
	if n := countPrefix(g.requests(), AssetsHost+"/12345/"+b.name); n != 0 {
		t.Errorf("the release check downloaded the image %d times", n)
	}
	r, err = u.Fetch(context.Background(), link)
	if err != nil || r.State != StateInstalled || len(ff.calls) != 1 || *reboots != 1 {
		t.Fatalf("upgrade command: %+v, %v, %d flashes, %d reboots", r, err, len(ff.calls), *reboots)
	}
	// update_flash off: the command is the agent's to refuse
	// (updateOnCommand); here, without InstallOnCommand, it only reports
	fi2, ff2, _ := flasherRig(t, "Image flash complete\n", nil)
	u2 := g.updater(t, k, fwbundle.KindFirmware, "v0.4.0", fi2)
	u2.o.Flash = false
	if r, err := u2.Fetch(context.Background(), link); err != nil || r.State != StateAvailable || len(ff2.calls) != 0 {
		t.Errorf("off: %+v, %v, %d flashes", r, err, len(ff2.calls))
	}
}
