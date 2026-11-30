// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

import (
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
