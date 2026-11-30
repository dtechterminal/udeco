// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"path/filepath"
	"testing"

	"github.com/dtechterminal/udeco/internal/unit"
)

// A freshly flashed udeco firmware unit has no config: the agent starts on
// the defaults (no console_ip, so no address may SSH-adopt; inform_url
// http://unifi:8080/inform), and keeps its state in unit.DecoDir even when
// procd hands it the image's read-only /etc/udeco/udeco-ap.json. The stock
// deployment still refuses a missing config or console_ip, and keeps its
// state next to its config.
func TestFirmwareConfigDefaults(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "udeco-ap.json")
	c, err := loadConfig(missing)
	if firmwareBuild {
		if err != nil || c.ConsoleIP != "" || c.InformURL != ctlfindDefaultInformURL || c.SSHDPort != defaultSSHDPort {
			t.Fatalf("firmware, no config: %+v, %v; want the defaults", c, err)
		}
		if got := stateBase("/etc/udeco/udeco-ap.json"); got != unit.DecoDir {
			t.Errorf("stateBase(image config) = %s, want %s", got, unit.DecoDir)
		}
		return
	}
	if err == nil {
		t.Errorf("stock, no config: loaded %+v", c)
	}
	if _, err := parseConfig([]byte(`{"inform_url":"http://192.168.0.1:8080/inform"}`)); err == nil {
		t.Error("stock: a config without console_ip was taken")
	}
	if got := stateBase("/x/y/udeco-ap.json"); got != "/x/y" {
		t.Errorf("stateBase = %s, want /x/y", got)
	}
}
