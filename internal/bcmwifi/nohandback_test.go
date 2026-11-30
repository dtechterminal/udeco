// SPDX-License-Identifier: GPL-2.0-or-later

package bcmwifi

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// NoHandBack (udeco firmware, I3): a first Apply that fails, with no
// last-good to roll back to, never restarts TP-Link's hostapd: the radios
// are left as they are and ErrNoHandBack says so; Rollback and HandBack
// never hand back either.
func TestNoHandBack(t *testing.T) {
	ctx := context.Background()
	f := newFakeDev(t)
	a := New(Options{Root: f.root, Run: f, NoHandBack: true, Logf: f.t.Logf, VerifyTimeout: 4 * time.Second})
	a.sleep = func(time.Duration) { f.tick() }
	f.failOn = func(argv []string) bool {
		return argv[0] == "hostapd" && strings.Contains(argv[len(argv)-1], "hapd-wl1")
	}
	p, err := a.Plan(ctx, twoSSIDs())
	if err != nil {
		t.Fatal(err)
	}
	err = a.Apply(ctx, p)
	if !errors.Is(err, ErrNoHandBack) {
		t.Fatalf("Apply = %v, want ErrNoHandBack", err)
	}
	f.failOn = nil
	if err := a.Rollback(ctx); !errors.Is(err, ErrNoHandBack) {
		t.Errorf("Rollback = %v, want ErrNoHandBack", err)
	}
	if err := a.HandBack(ctx); !errors.Is(err, ErrNoHandBack) {
		t.Errorf("HandBack = %v, want ErrNoHandBack", err)
	}
	for _, tp := range []string{"hostapd -B -P /tmp/wl0.1_hapd.pid /tmp/wl0.1_hapd.conf", "hostapd -B -P /tmp/wl1.1_hapd.pid /tmp/wl1.1_hapd.conf"} {
		if f.called(tp) {
			t.Errorf("TP-Link's hostapd restarted: %q", tp)
		}
	}
}
