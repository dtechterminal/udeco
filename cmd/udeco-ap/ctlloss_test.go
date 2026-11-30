// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/bcmwifi"
)

// ctlWifi is bcmwifi's hand-back and controller-loss LED over fakeWifi.
type ctlWifi struct{ *fakeWifi }

func (w ctlWifi) HandBack(ctx context.Context) error {
	w.rec.add("handback")
	w.mu.Lock()
	defer w.mu.Unlock()
	w.own(false)
	return nil
}

func (w ctlWifi) ControllerLost(ctx context.Context, lost bool) error {
	w.rec.add(fmt.Sprintf("ctl-led:%v", lost))
	return nil
}

// setUptime is /proc/uptime under the harness root.
func setUptime(t *testing.T, root string, up int) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "proc/uptime"), []byte(fmt.Sprintf("%d.00 9000.00\n", up)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// ctlHarness: takeover with apply, a tick every 10 ms, the controller-loss
// Wi-Fi, and a switch that makes every inform fail at once.
func ctlHarness(t *testing.T, mod func(*Config)) (*harness, *atomic.Bool) {
	h := newHarness(t, func(c *Config, o *options) {
		c.Takeover, c.Apply = true, true
		o.t.enforceEvery = 10 * time.Millisecond
		o.t.fastEnforce = 10 * time.Millisecond
		if mod != nil {
			mod(c)
		}
	})
	h.a.o.newWifi = func(bo bcmwifi.Options) wifiApplier { h.built++; h.wopts = bo; return ctlWifi{h.wifi} }
	var down atomic.Bool
	real := httpPoster(time.Second)
	h.a.o.post = func(ctx context.Context, u string, b []byte) (int, []byte, error) {
		if down.Load() {
			return 0, nil, errors.New("controller down")
		}
		return real(ctx, u, b)
	}
	return h, &down
}

// waitTicks waits for n more Enforce passes.
func waitTicks(t *testing.T, h *harness, n int) {
	t.Helper()
	from := h.rec.count("enforce")
	eventually(t, fmt.Sprintf("%d ticks", n), func() bool { return h.rec.count("enforce") >= from+n })
}

// The controller silent for controller_loss_s (900 s, from the last
// answered inform) and absent (nothing answers ARP for its address), with
// controller_loss_action handback: the unit is handed back (bcmwifi HandBack, then
// decosys Restore) and the agent observes, the reason in the marker. One
// second less: nothing but the LED, which shows the loss once
// controllerWindow has passed. The agent started again with the marker
// (after a reboot too: startGuard) takes over again at the first answered
// inform.
func TestControllerLossHandBack(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	h, down := ctlHarness(t, func(c *Config) { c.ControllerLossAction = lossHandBack })
	withARP(h, arpingOut(harnessC))
	h.ctl.queue(adoptReply, provisionReply(testCfg))
	h.start()
	eventually(t, "apply", func() bool { return h.rec.index("apply") >= 0 })
	posts := strings.Count(h.logs.all(), "POST: ")
	down.Store(true)
	eventually(t, "an inform failed", func() bool { return strings.Count(h.logs.all(), "POST: ") > posts })
	setUptime(t, h.root, 5000+int(controllerWindow.Seconds())-1)
	waitTicks(t, h, 3)
	if h.rec.index("ctl-led:true") >= 0 {
		t.Fatal("LED shows the loss inside controllerWindow")
	}
	setUptime(t, h.root, 5000+899)
	eventually(t, "LED", func() bool { return h.rec.index("ctl-led:true") >= 0 })
	waitTicks(t, h, 3)
	if h.rec.index("restore") >= 0 || h.rec.index("handback") >= 0 || !h.a.takeover.Load() {
		t.Fatalf("handed back 1 s early: %v", h.rec.list())
	}
	setUptime(t, h.root, 5000+900)
	eventually(t, "restore", func() bool { return h.rec.index("restore") >= 0 })
	h.stop()
	if hb, r := h.rec.index("handback"), h.rec.index("restore"); hb < 0 || hb > r || h.a.takeover.Load() {
		t.Errorf("handback %d restore %d takeover %v", hb, r, h.a.takeover.Load())
	}
	marker := filepath.Join(h.root, "tp_data/udeco", observeMarker)
	why := readMarker(marker)
	if !strings.Contains(why, "controller unreachable: no inform answered for 15m0s (controller_loss_s 900)") {
		t.Errorf("marker %q", why)
	}
	if n := countRingEvents(t, h.root, "controller loss: "); n != 1 {
		t.Errorf("%d controller-loss events", n)
	}

	// the next start (a restart or a reboot) observes until the
	// controller answers, then ends so the supervisor takes over again
	o := h.a.o
	o.forceObserve = startGuard(h.cfg, h.root, o.base, o.runDir, time.Now(), t.Logf)
	if !strings.Contains(o.forceObserve, "controller unreachable") {
		t.Fatalf("start guard: %q", o.forceObserve)
	}
	o.post = nil
	a, err := newAgent(h.cfg, o)
	if err != nil {
		t.Fatal(err)
	}
	if a.takeover.Load() {
		t.Fatal("started in takeover with the marker")
	}
	done := make(chan error, 1)
	go func() { done <- a.run(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("observe mode did not end at the answered inform")
	}
	if readMarker(marker) != "" {
		t.Error("marker still in place")
	}
	if startGuard(h.cfg, h.root, o.base, o.runDir, time.Now(), t.Logf) != "" {
		t.Error("the start after the release still observes")
	}
}

// HARD RULE: never a hand-back (nor the LED's loss) while the controller
// answers, however long the agent runs: the uptime moves 120 s at a time,
// each step followed by answered informs, to well past controller_loss_s.
func TestControllerLossNeverWhileAnswered(t *testing.T) {
	h, _ := ctlHarness(t, nil)
	h.ctl.queue(adoptReply, provisionReply(testCfg))
	h.start()
	eventually(t, "apply", func() bool { return h.rec.index("apply") >= 0 })
	for up := 5000; up <= 5000+4*900; up += 120 {
		setUptime(t, h.root, up)
		n := h.ctl.count()
		eventually(t, "answered informs", func() bool { return h.ctl.count() >= n+2 })
		waitTicks(t, h, 2)
	}
	h.stop()
	if h.rec.index("restore") >= 0 || h.rec.index("handback") >= 0 || h.rec.index("ctl-led:true") >= 0 || !h.a.takeover.Load() {
		t.Errorf("takeover %v calls %v", h.a.takeover.Load(), h.rec.list())
	}
	if readMarker(filepath.Join(h.root, "tp_data/udeco", observeMarker)) != "" {
		t.Error("marker written while the controller answers")
	}
}

// The rule itself (controllerLossTick on the worker, at the moment of
// acting; the controller absent, controller_loss_action handback: the
// reach itself is TestControllerLossReach): an inform answered within
// controllerWindow always stops it,
// whatever the silence before; the silence is this run's own, from the
// later of the last answered inform and this run's boot gate; unknown
// uptime or a gate not yet open is never silence; controller_loss false,
// observe mode and jio-mtk never hand back; controller_loss_s never acts
// under controllerWindow.
func TestControllerLossRule(t *testing.T) {
	stockOnly(t) // observe, hand-back or stock defaults: not in udeco firmware builds
	const up = 100000
	for _, c := range []struct {
		name          string
		answeredAgo   int // < 0: none known
		startAgo      int // < 0: the gate is not open yet
		noUptime      bool
		mod           func(*Config)
		observe, want bool
	}{
		{name: "answered just now, long run", answeredAgo: 0, startAgo: 50000},
		{name: "answered 599 s ago", answeredAgo: 599, startAgo: 50000},
		{name: "answered 899 s ago", answeredAgo: 899, startAgo: 50000},
		{name: "answered 900 s ago", answeredAgo: 900, startAgo: 50000, want: true},
		{name: "none, gate 899 s ago", answeredAgo: -1, startAgo: 899},
		{name: "none, gate 900 s ago", answeredAgo: -1, startAgo: 900, want: true},
		{name: "earlier run's answer, this run young", answeredAgo: 5000, startAgo: 100},
		{name: "earlier run's answer, this run 900 s", answeredAgo: 5000, startAgo: 900, want: true},
		{name: "gate not open", answeredAgo: -1, startAgo: -1},
		{name: "no uptime", answeredAgo: -1, startAgo: 5000, noUptime: true},
		{name: "controller_loss false", answeredAgo: -1, startAgo: 5000, mod: func(c *Config) { c.ControllerLoss = new(bool) }},
		{name: "observe", answeredAgo: -1, startAgo: 5000, observe: true},
		{name: "jio-mtk", answeredAgo: -1, startAgo: 5000, mod: func(c *Config) { c.Platform = PlatformJio }},
		{name: "controller_loss_s 1: still 600 s", answeredAgo: -1, startAgo: 599, mod: func(c *Config) { c.ControllerLossS = 1 }},
		{name: "controller_loss_s 1 at 600 s", answeredAgo: -1, startAgo: 600, mod: func(c *Config) { c.ControllerLossS = 1 }, want: true},
		{name: "controller_loss_s 3600", answeredAgo: 3599, startAgo: 50000, mod: func(c *Config) { c.ControllerLossS = 3600 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, func(cfg *Config, o *options) { cfg.Takeover, cfg.Apply = true, true })
			h.cfg.ControllerLossAction = lossHandBack
			if c.mod != nil {
				c.mod(h.cfg)
			}
			withARP(h, arpingOut(harnessC))
			a := h.a
			a.sys, a.wifi = h.sys, ctlWifi{h.wifi}
			a.takeover.Store(!c.observe)
			setUptime(t, h.root, up)
			if c.answeredAgo >= 0 {
				a.reach.up, a.reach.known = float64(up-c.answeredAgo), true
			}
			if c.startAgo >= 0 {
				a.reach.start = float64(up - c.startAgo)
			}
			if c.noUptime {
				os.Remove(filepath.Join(h.root, "proc/uptime"))
			}
			if c.answeredAgo >= 0 && c.answeredAgo < int(controllerWindow.Seconds()) && !a.controllerAnswered() {
				t.Fatal("setup: the controller should count as answering")
			}
			got := a.controllerLossTick(context.Background())
			restored := h.rec.index("restore") >= 0
			if got != c.want || restored != c.want {
				t.Errorf("handed back %v (restore %v), want %v: %v", got, restored, c.want, h.rec.list())
			}
			if a.controllerAnswered() && got {
				t.Error("handed back while the controller counts as answering")
			}
		})
	}
}

// The LED follows the controller's reach (worker): lost after
// controllerWindow, back at once after an answered inform (a job from the
// loop goroutine), each change made once; a failed call is tried again at
// the next tick; nothing in observe mode.
func TestControllerLossLEDTick(t *testing.T) {
	h := newHarness(t, func(cfg *Config, o *options) { cfg.Takeover, cfg.Apply = true, true })
	a := h.a
	a.wifi = ctlWifi{h.wifi}
	a.takeover.Store(true)
	ctx := context.Background()
	setUptime(t, h.root, 10000)
	a.reach.start = 10000 - 599
	a.controllerLEDTick(ctx)
	setUptime(t, h.root, 10001)
	a.controllerLEDTick(ctx)
	a.controllerLEDTick(ctx)
	a.informAnswered()
	a.controllerBack()
	select {
	case j := <-a.jobs:
		j.fn(ctx)
	default:
		t.Fatal("no LED job after the answered inform")
	}
	a.controllerBack() // nothing shown: no job
	if len(a.jobs) != 0 {
		t.Error("a second LED job")
	}
	if got := strings.Join(h.rec.list(), ","); got != "ctl-led:true,ctl-led:false" {
		t.Errorf("calls %s", got)
	}
	if n := countRingEvents(t, h.root, "LED steady red"); n != 1 {
		t.Errorf("%d LED events", n)
	}
	a.takeover.Store(false)
	setUptime(t, h.root, 20000)
	a.controllerLEDTick(ctx)
	if h.rec.count("ctl-led:true") != 1 {
		t.Errorf("observe mode drove the LED: %v", h.rec.list())
	}
}
