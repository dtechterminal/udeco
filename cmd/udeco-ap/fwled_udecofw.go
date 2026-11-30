// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package main

// The LED on udeco firmware (firmware-design.md §10): the UniFi state
// machine of decosys.LEDFor on the leds daemon calls of decosys.LEDCalls.
// The loop works beside bcmwifi's own LED calls, which stay as they are:
// LED on/off and locate (the controller's override and LED-off win over
// this loop: the daemon's off event outranks the rest) and the
// controller-loss red; this loop adds pending adoption, the rescue SSH
// and upgrading, and puts connected/lost back when one of those ends.
// Resetting is the factory default's own (factory_udecofw.go). A failed
// call is logged once per state and not retried: the LED never stands in
// the way of anything.

import (
	"context"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dtechterminal/udeco/internal/decosys"
)

// ledEvery: how often the LED state is decided.
var ledEvery = 2 * time.Second

// fwUpgrading: an upgrade is being written (the updater sets it).
var fwUpgrading atomic.Bool

// setUpgradeLED shows (true) or ends (false) the upgrading LED.
func setUpgradeLED(on bool) { fwUpgrading.Store(on) }

// ledInputs reads what the LED state is decided from (any goroutine).
func (a *agent) ledInputs() decosys.LEDInputs {
	in := decosys.LEDInputs{Upgrading: fwUpgrading.Load(), RescueOpen: a.rescue.open.Load()}
	a.reach.mu.Lock()
	in.Booting = a.reach.start == 0 // the boot gate has not opened
	a.reach.mu.Unlock()
	if c := a.creds.Load(); c != nil {
		in.Adopted = c.adopted
	}
	_, in.ControllerLost = a.controllerSilent(max(a.reachWindow(), 0))
	return in
}

// ledLoop follows the state until ctx ends.
func (a *agent) ledLoop(ctx context.Context) {
	shown := decosys.LEDBooting // the daemon's own power-on pattern
	t := time.NewTicker(ledEvery)
	defer t.Stop()
	for {
		if want := decosys.LEDFor(a.ledInputs()); want != shown {
			a.ledShow(ctx, shown, want)
			shown = want
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ledShow makes the calls from one state to the next.
func (a *agent) ledShow(ctx context.Context, from, to decosys.LEDState) {
	for _, c := range decosys.LEDCalls(from, to) {
		if _, err := a.o.run.Run(ctx, "ubus", c...); err != nil {
			unv := ""
			if decosys.LEDUnverified(to) {
				unv = " (a call not yet seen working on a unit)"
			}
			a.logf("led %s: ubus %s: %v%s", to, strings.Join(c, " "), err, unv)
		}
	}
	a.logf("led: %s -> %s", from, to)
}
