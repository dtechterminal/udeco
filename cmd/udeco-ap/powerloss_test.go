// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setBootID(t *testing.T, root, id string) {
	t.Helper()
	p := filepath.Join(root, "proc/sys/kernel/random/boot_id")
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(id+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func countRingEvents(t *testing.T, root, what string) int {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(root, "tp_data/udeco", eventsFile))
	return strings.Count(string(b), what)
}

// A crash loop restarts the agent every few seconds; each start used to
// append "OBSERVE MODE FORCED" to the event ring on flash (wear, and the
// ring's history pushed out). It goes there once a boot; every start
// still logs it.
func TestForcedObserveEventOncePerBoot(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover, c.Apply = true, true
		o.forceObserve = "crash loop"
	})
	setBootID(t, h.root, "boot-1")
	restart := func() {
		t.Helper()
		a, err := newAgent(h.cfg, h.a.o)
		if err != nil {
			t.Fatal(err)
		}
		h.a = a
		h.logs = &logBuf{}
		h.a.o.logf = h.logs.logf
		a.events.logf = a.logf
		h.start()
		eventually(t, "inform", func() bool { return h.ctl.count() > 0 })
		h.stop()
		if !strings.Contains(h.logs.all(), "OBSERVE MODE FORCED (crash loop)") {
			t.Error("the start did not log the forced observe")
		}
	}
	h.start()
	eventually(t, "inform", func() bool { return h.ctl.count() > 0 })
	h.stop()
	restart()
	restart()
	if n := countRingEvents(t, h.root, "OBSERVE MODE FORCED"); n != 1 {
		t.Errorf("3 starts in one boot: %d forced-observe events, want 1", n)
	}
	if !strings.Contains(h.logs.all(), "in the event log already this boot") {
		t.Errorf("a repeat start does not say why it wrote no event:\n%s", h.logs.all())
	}
	// a new boot gets its event
	setBootID(t, h.root, "boot-2")
	restart()
	if n := countRingEvents(t, h.root, "OBSERVE MODE FORCED"); n != 2 {
		t.Errorf("after a reboot: %d forced-observe events, want 2", n)
	}
}

// The Garage after a power cut: state.json and system_cfg.txt with zero
// bytes and no backup. The agent used to exit at every start ("unexpected
// end of JSON input"); it now records the event, sets the file aside and
// informs as a new unit.
func TestEmptyStateFileDoesNotStopTheAgent(t *testing.T) {
	h := newHarness(t, nil)
	sess := filepath.Join(h.root, "tp_data/udeco", sessionSub)
	for _, f := range []string{"state.json", "system_cfg.txt"} {
		if err := os.WriteFile(filepath.Join(sess, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.start()
	eventually(t, "inform", func() bool { return h.ctl.count() > 0 })
	h.stop()
	if n := countRingEvents(t, h.root, "STATE FILE"); n != 1 {
		t.Errorf("%d state-file events, want 1:\n%s", n, h.logs.all())
	}
	if n := countRingEvents(t, h.root, "SYSTEM_CFG FILE"); n != 1 {
		t.Errorf("%d system_cfg events, want 1", n)
	}
	if _, err := os.Stat(filepath.Join(sess, "system_cfg.txt")); !os.IsNotExist(err) {
		t.Errorf("empty system_cfg.txt left in place: %v", err)
	}
	ents, _ := os.ReadDir(sess)
	aside := false
	for _, e := range ents {
		aside = aside || strings.HasPrefix(e.Name(), "state.json.corrupt-")
	}
	if !aside {
		t.Errorf("no state.json.corrupt-* in %v", ents)
	}
	if b, err := os.ReadFile(filepath.Join(sess, "state.json")); err != nil || len(b) == 0 {
		t.Errorf("no new state saved: %q %v", b, err)
	}
}

// The Garage's installed config (as on the unit when its state was lost)
// still parses and validates unchanged.
func TestGarageInstalledConfigAccepted(t *testing.T) {
	const installed = `{"ft": true,"inform_every_s":10,"login_lock":false,"driver_dtim_bands":{"ng":2},
 "inform_url": "http://192.168.0.1:8080/inform",
 "console_ip": "192.168.0.1",
 "model": "UHDIW",
 "platform": "jio-mtk",
 "sshd_port": 2222,
 "takeover": true,
 "apply": true,
 "wpa3": true, "site_survey": true,
 "ports_unlocked": [1],
 "log": "stderr"
}
`
	p := filepath.Join(t.TempDir(), "udeco-ap.json")
	if err := os.WriteFile(p, []byte(installed), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !c.jio() || c.Model != "UHDIW" || !c.Takeover || !c.Apply || c.SSHDPort != 2222 {
		t.Errorf("parsed %+v", c)
	}
}
