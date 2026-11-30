// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"strings"
	"testing"

	"github.com/dtechterminal/udeco/internal/inform"
)

type defaultHook struct{ n int }

func (h *defaultHook) SetDefault() { h.n++ }

type upgradeHook struct {
	take         bool
	version, url string
	calls        int
	answer       []string
}

func (h *upgradeHook) Upgrade(version, url string) (bool, []string) {
	h.calls++
	h.version, h.url = version, url
	return h.take, h.answer
}

// setdefault with a hook: the session is reset as before, and the hook is
// told once (udeco firmware resets the unit itself).
func TestSetDefaultHook(t *testing.T) {
	x := newSession(t)
	x.S.Key, x.S.Adopted = newKey, true
	h := &defaultHook{}
	x.OnSetDefault = h
	o := handle(t, x, `{"_type":"setdefault"}`)
	if h.n != 1 || !o.Reset || x.S.Key != inform.DefaultKeyHex || x.S.Adopted {
		t.Fatalf("hook calls %d, reset %v, key %s adopted %v", h.n, o.Reset, x.S.Key, x.S.Adopted)
	}
	if !strings.Contains(strings.Join(o.Events, "\n"), "factory default") {
		t.Errorf("events %q: no factory default noted", o.Events)
	}
	// without a hook the AP itself is left as it is (stock deployment)
	y := newSession(t)
	o = handle(t, y, `{"_type":"setdefault"}`)
	if !strings.Contains(strings.Join(o.Events, "\n"), "the AP itself is not reset") {
		t.Errorf("events %q", o.Events)
	}
}

// upgrade: a hook that takes it replaces the faked upgrade (no version
// change, no faked reboot); one that declines leaves the fake.
func TestUpgradeHook(t *testing.T) {
	x := newSession(t)
	boot := x.Boot
	h := &upgradeHook{take: true, answer: []string{"upgrade: refused, not a udeco image"}}
	x.OnUpgrade = h
	o := handle(t, x, `{"_type":"upgrade","version":"9.9.9","url":"http://fw.example/ual6.bin"}`)
	if h.calls != 1 || h.version != "9.9.9" || h.url != "http://fw.example/ual6.bin" {
		t.Fatalf("hook got %d calls %q %q", h.calls, h.version, h.url)
	}
	if x.S.Version == "9.9.9" || !x.Boot.Equal(boot) || o.Changed {
		t.Errorf("a handled upgrade was faked: version %q boot moved %v changed %v", x.S.Version, !x.Boot.Equal(boot), o.Changed)
	}
	if strings.Join(o.Events, "\n") != "upgrade: refused, not a udeco image" {
		t.Errorf("events %q", o.Events)
	}
	h.take = false
	o = handle(t, x, `{"_type":"upgrade","version":"9.9.9","url":"http://fw.example/ual6.bin"}`)
	if x.S.Version != "9.9.9" || !strings.Contains(strings.Join(o.Events, "\n"), "NOT applied") {
		t.Errorf("a declined upgrade: version %q events %q, want the faked one", x.S.Version, o.Events)
	}
}
