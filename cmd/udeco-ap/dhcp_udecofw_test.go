// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A fault that keeps ending the DHCP client's runs (br-lan admin-down:
// every send fails, one end every ~70 s) writes to flash a few times an
// hour, not ~51: the first end and a change of reason are events, the
// same reason again is a log line until an hour has passed, when one
// event counts the ends logged only. A run that held for a while makes
// its end news again.
func TestDHCPEndsRateLimited(t *testing.T) {
	var d dhcpEnds
	t0 := time.Unix(1e9, 0)
	const down = "send failed 5 times in a row: network is down"
	every := 70 * time.Second
	var evs []string
	for i := range 24 * 51 { // a day of ends
		if ev := d.note(down, t0.Add(time.Duration(i)*every), time.Minute); ev != "" {
			evs = append(evs, ev)
		}
	}
	if len(evs) < 24 || len(evs) > 25 {
		t.Fatalf("%d events in a day of the same end, want one an hour", len(evs))
	}
	if !strings.Contains(evs[0], "ended: "+down) || strings.Contains(evs[0], "logged only") {
		t.Errorf("first: %q", evs[0])
	}
	if !strings.Contains(evs[1], "ends since the last such event were logged only") {
		t.Errorf("second: %q", evs[1])
	}

	// a new reason is an event at once; reasons that keep changing still
	// stop at dhcpEndEvents an hour
	var c dhcpEnds
	now := t0
	n := 0
	for i := range 40 {
		now = now.Add(every)
		why := "a"
		if i%2 == 1 {
			why = "b"
		}
		if c.note(why, now, time.Minute) != "" {
			n++
		}
		if i == 1 && n != 2 {
			t.Fatalf("a change of reason was not written: %d events", n)
		}
	}
	// 40 ends over 46 min: one window
	if n != dhcpEndEvents {
		t.Errorf("%d events for flapping reasons in under an hour, want %d", n, dhcpEndEvents)
	}

	// a run that held for longer than dhcpEndSteady: its end is news
	var s dhcpEnds
	if s.note(down, t0, time.Minute) == "" || s.note(down, t0.Add(every), time.Minute) != "" {
		t.Fatal("the same end twice in a row")
	}
	if s.note(down, t0.Add(30*time.Minute), dhcpEndSteady) == "" {
		t.Error("the end of a steady run was not written")
	}
}

// Reasons that carry numbers (br-lan made anew: its old and new ifindex)
// are one class: netifd rebuilding br-lan again and again is one event,
// not one per ifindex, and does not use up the cap. A class not yet seen
// in the window is written even when the cap is used up: three ifindex
// ends, then a panic, all in one window, and the panic is on flash.
func TestDHCPEndsNewClassBypassesCap(t *testing.T) {
	t0 := time.Unix(1e9, 0)
	every := 70 * time.Second
	anew := func(i int) string {
		return fmt.Sprintf("%s was made anew (ifindex %d, now %d)", ctlDev, 7+i, 8+i)
	}
	const panicked = "panic: runtime error: invalid memory address or nil pointer dereference"

	var d dhcpEnds
	now := t0
	var evs []string
	for i := range 3 {
		now = now.Add(every)
		if ev := d.note(anew(i), now, time.Minute); ev != "" {
			evs = append(evs, ev)
		}
	}
	now = now.Add(every)
	if ev := d.note(panicked, now, time.Minute); !strings.Contains(ev, panicked) {
		t.Fatalf("a panic after 3 ifindex ends in one window was not written: %q", ev)
	}
	if len(evs) != 1 || !strings.Contains(evs[0], anew(0)) {
		t.Errorf("br-lan made anew 3 times: events %q, want the first only", evs)
	}

	// the cap used up by reasons that keep changing, then two classes not
	// seen in the window: each is written once
	var c dhcpEnds
	now = t0
	for i := range dhcpEndEvents {
		now = now.Add(every)
		if c.note(fmt.Sprintf("receive failed 5 times in a row: reason %c", 'a'+i), now, time.Minute) == "" {
			t.Fatalf("reason %d not written", i)
		}
	}
	now = now.Add(every)
	if c.note(anew(0), now, time.Minute) == "" {
		t.Fatal("a class not seen in the window was capped")
	}
	now = now.Add(every)
	if c.note(panicked, now, time.Minute) == "" {
		t.Fatal("a panic after the cap was used up was not written")
	}
	// flapping between classes already seen stays capped for the rest of
	// the window, ifindex numbers and all
	for i := range 40 {
		now = now.Add(every / 2)
		if now.Sub(t0) >= dhcpEndWindow {
			break
		}
		why := panicked
		if i%2 == 1 {
			why = anew(i)
		}
		if ev := c.note(why, now, time.Minute); ev != "" {
			t.Fatalf("end %d (%q) %s into the window, after the cap: %q", i, why, now.Sub(t0), ev)
		}
	}
}

func TestDHCPEndClass(t *testing.T) {
	for _, c := range [][2]string{
		{ctlDev + " was made anew (ifindex 7, now 8)", ctlDev + " was made anew (ifindex 12, now 130)"},
		{"panic: runtime error: index out of range [3] with length 2", "panic: runtime error: index out of range [5] with length 1"},
		{"panic: bad pointer 0xc000a1b2", "panic: bad pointer 0xdeadbeef"},
	} {
		if a, b := dhcpEndClass(c[0]), dhcpEndClass(c[1]); a != b {
			t.Errorf("%q and %q: classes %q and %q", c[0], c[1], a, b)
		}
	}
	for _, c := range [][2]string{
		{"send failed 5 times in a row: network is down", "receive failed 5 times in a row: network is down"},
		{"panic: runtime error: index out of range [3] with length 2", ctlDev + " was made anew (ifindex 7, now 8)"},
		{ctlDev + " is gone (route ip+net: no such network interface)", ctlDev + " was made anew (ifindex 7, now 8)"},
	} {
		if dhcpEndClass(c[0]) == dhcpEndClass(c[1]) {
			t.Errorf("%q and %q: one class", c[0], c[1])
		}
	}
}

// The agent sets promote_secondaries on all, default and br-lan where
// it is 0 (the Deco's kernel), leaves a 1 alone, and skips a missing
// entry quietly.
func TestPromoteSecondaries(t *testing.T) {
	conf := t.TempDir()
	for d, v := range map[string]string{"all": "0\n", "default": "1\n", "br-lan": "0\n"} {
		if err := os.MkdirAll(filepath.Join(conf, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(conf, d, "promote_secondaries"), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	promoteSecondaries(conf, "br-lan", logf)
	for _, d := range []string{"all", "default", "br-lan"} {
		if b, _ := os.ReadFile(filepath.Join(conf, d, "promote_secondaries")); strings.TrimSpace(string(b)) != "1" {
			t.Errorf("%s: %q, want 1", d, b)
		}
	}
	promoteSecondaries(filepath.Join(conf, "none"), "br-lan", logf)
	if len(logs) > 0 {
		t.Errorf("logged %v", logs)
	}
}
