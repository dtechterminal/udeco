// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/repotest"
)

// A crash loop after an inform the controller answered within
// controllerWindow writes no marker and forces no observe: the start waits
// crashBackoff. An older answer (or none) forces observe as before.
func TestStartGuardRecentInform(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	var slept []time.Duration
	crashSleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { crashSleep = time.Sleep })
	// nothing answers ARP for the controller (absent: TestCrashLoopReach)
	stubCrashARP(t, func(ip string) string { return arpingOut(ip) })
	cfg := &Config{Takeover: true, InformURL: "http://192.168.0.1:8080/inform"}
	for _, c := range []struct {
		ago    int // s since the answered inform; < 0: none
		forced bool
	}{{10, false}, {int(controllerWindow.Seconds()) - 1, false}, {int(controllerWindow.Seconds()), true}, {-1, true}} {
		root := t.TempDir()
		openGate(t, root, "2000.00 1.00")
		if c.ago >= 0 {
			p := filepath.Join(root, "tmp/udeco", informOKFile)
			os.MkdirAll(filepath.Dir(p), 0o700)
			os.WriteFile(p, []byte(strconv.Itoa(2000+crashStarts-c.ago)+"\n"), 0o600)
		}
		slept = nil
		var why string
		for i := range crashStarts {
			os.WriteFile(filepath.Join(root, "proc/uptime"), []byte(fmt.Sprintf("%d.00 1.00\n", 2000+i+1)), 0o644)
			why = startGuard(cfg, root, "/tp_data/udeco", "/tmp/udeco", time.Now(), t.Logf)
		}
		marker := readMarker(filepath.Join(root, "tp_data/udeco", observeMarker))
		if c.forced {
			if !strings.Contains(why, "crash loop") || marker == "" || len(slept) != 0 {
				t.Errorf("answered %d s ago: why %q marker %q slept %v", c.ago, why, marker, slept)
			}
		} else if why != "" || marker != "" || len(slept) != 1 || slept[0] != crashBackoff {
			t.Errorf("answered %d s ago: why %q marker %q slept %v", c.ago, why, marker, slept)
		}
	}
}

// The agent records each answered inform in the run directory (at most
// every informOKEvery s) and reads it back at the next start of the boot.
func TestInformOKRecord(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	eventually(t, "inform", func() bool { return h.ctl.count() > 0 })
	eventually(t, "record", func() bool {
		v, ok := readInformOK(filepath.Join(h.root, "tmp/udeco", informOKFile))
		return ok && v == 5000
	})
	h.stop()
	if !h.a.controllerAnswered() {
		t.Error("not reachable right after an answered inform")
	}
	a, err := newAgent(h.cfg, h.a.o)
	if err != nil {
		t.Fatal(err)
	}
	if !a.controllerAnswered() {
		t.Error("the next start does not know the last answered inform")
	}
	openGate(t, h.root, fmt.Sprintf("%d.00 1.00", 5000+int(controllerWindow.Seconds())))
	if a.controllerAnswered() {
		t.Error("reachable after a silent window")
	}
}

// A forced observe from the marker ends at the first answered inform:
// the marker is moved aside, the event logged, the run ends (nil) without
// a takeover handle; with the marker unmovable the agent keeps observing.
func TestForcedObserveReleasedByController(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover, c.Apply = true, true
		o.forceObserve = "marker /tp_data/udeco/force-observe: test"
	})
	marker := filepath.Join(h.root, "tp_data/udeco", observeMarker)
	if err := writeMarker(marker, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	h.start()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("did not exit once the controller answered")
	}
	h.cancel()
	h.cancel = nil
	if h.built != 0 || h.a.takeover.Load() {
		t.Errorf("built %d takeover %v", h.built, h.a.takeover.Load())
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("marker still there: %v", err)
	}
	if m, _ := filepath.Glob(marker + ".cleared-*"); len(m) != 1 {
		t.Errorf("moved aside as %v", m)
	}
	if n := countRingEvents(t, h.root, "the controller answers"); n != 1 {
		t.Errorf("%d release events", n)
	}
}

// The Garage's gateway guard writes no marker at its second reboot strike
// while the agent's last answered inform is within INFORM_WINDOW, which is
// controllerWindow.
func TestJioGuardNoMarkerWhileAgentInforms(t *testing.T) {
	m := regexp.MustCompile(`(?m)^\s*INFORM_WINDOW=(\d+)`).FindStringSubmatch(repotest.Read(t, jioStart))
	if m == nil || m[1] != strconv.Itoa(int(controllerWindow.Seconds())) {
		t.Fatalf("jio-start.sh INFORM_WINDOW %v, want %v", m, controllerWindow.Seconds())
	}
	a := t.TempDir()
	// the fake uptime starts at 5000 and the reboot comes at 5030
	os.WriteFile(filepath.Join(a, informOKFile), []byte("4990\n"), 0o600)
	silent := "GW=203.0.113.1\nROLLBACK_AFTER=100000\nREBOOT_AFTER=30\nping() { return 1; }\nsync() { :; }\nA=" + a + "\n"
	g := runGuard(t, map[string]string{"udeco-ap.gz": guardNewBuild, "udeco-ap.json": guardU7LT, "guard.strikes": "1\n"}, silent, 8)
	if why := readMarker(filepath.Join(g.d, observeMarker)); why != "" {
		t.Errorf("marker written while the agent informs: %q", why)
	}
	if !strings.Contains(g.events, "force-observe not written (strike 2)") {
		t.Errorf("events:\n%s", g.events)
	}
}
