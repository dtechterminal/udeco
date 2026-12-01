// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package decosys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stockLists skips a test of the TP-Link stop lists: udeco firmware builds
// have none (services_udecofw.go).
func stockLists(t *testing.T) {
	t.Helper()
	t.Skip("udeco firmware build: no TP-Link stop lists or reset wrapper")
}

// The image's own reset handler (firmware/deco-x20/overlay/etc/rc.button/
// reset) is never replaced by the stock deployment's wrapper: not in phase
// 1 (InstallResetButton) and not by Enforce (buttonStep).
func TestFirmwareKeepsImageResetHandler(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "etc/rc.button/reset")
	os.MkdirAll(filepath.Dir(p), 0o755)
	const image = "#!/bin/sh\n# udeco firmware reset handler\n"
	os.WriteFile(p, []byte(image), 0o755)
	if ok, err := InstallResetButton(root); ok || err != nil {
		t.Errorf("InstallResetButton = %v, %v; want a no-op", ok, err)
	}
	if b, _ := os.ReadFile(p); string(b) != image {
		t.Errorf("handler replaced:\n%s", b)
	}
	if st := (&Manager{o: Options{Root: root}}).buttonStep(); st != nil {
		t.Errorf("Enforce would install the wrapper: %v", st)
	}
	if _, err := os.Stat(filepath.Join(root, resetBackup)); !os.IsNotExist(err) {
		t.Errorf("saved the image's handler as TP-Link's: %v", err)
	}
}

// On udeco firmware Enforce stops the TP-Link daemons a phase-1 image
// still carries that change the radios, the clients or the LED (awnd, nrd,
// acsd2, the Wi-Fi triggers ...), as the stock takeover does, and nothing
// else, even on a unit that runs all of TP-Link's (the 205 fixture): no
// management, cloud or web UI target. wan goes too (its boot work, the
// ports into br-lan, is done by the gate). Restore starts none of them
// again.
func TestFirmwareEnforceStopsOnlyWiFiDaemons(t *testing.T) {
	u := newUnit(t, "205")
	r := newFakeRun()
	r.on("/bin/ubus call service list", string(readFixture(t, "ubus-service-list-205.json")), nil)
	m := newManager(u, r, false)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	ran := strings.Join(r.take(), "\n")
	t.Logf("firmware Enforce:\n%s", ran)
	for _, want := range []string{"/etc/init.d/awn stop", "/etc/init.d/nrd stop", "/etc/init.d/wan stop", `service delete {"name":"wifi"}`} {
		if !strings.Contains(ran, want) {
			t.Errorf("firmware Enforce did not run %q", want)
		}
	}
	for _, never := range []string{"tmpsvr", "dropbear", "uhttpd", "cloud", "mgmt false", "tipc"} {
		if strings.Contains(ran, never) {
			t.Errorf("firmware Enforce ran %q", never)
		}
	}
	for _, tg := range allTargets() {
		if !tg.kill && !tg.noRestore {
			t.Errorf("%s: Restore would start it again", tg.init)
		}
	}
	if err := m.Restore(context.Background()); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	for _, c := range r.take() {
		if strings.HasSuffix(c, " start") && !strings.Contains(c, "ntpd") || strings.Contains(c, "mgmt true") {
			t.Errorf("firmware Restore ran %q", c)
		}
	}
}
