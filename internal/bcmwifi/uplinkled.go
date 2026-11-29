// SPDX-License-Identifier: GPL-2.0-or-later

package bcmwifi

import (
	"context"
	"strings"
)

// The uplink-loss LED (docs/deco/features/uplink-loss.md). A U6 whose
// uplink is gone shows a fast blink. The Deco's leds daemon (actions.go
// LED) has TP-Link's own "lost the uplink" signal in its conn controller,
// as read with `ubus call leds status {"verbose":true}` after each call on
// the Hallway X20 (2026-11-20):
//
//   - conn "online":  event [1,0], green, steady;
//   - conn "offline": event [1,1], red, steady (on 4000 ms, off 0);
//   - conn "ap-lost": event [1,2], red, blink (747 ms on, 463 ms off).
//
// The hold (ssidhold.go) sets "ap-lost", the blink being the closest to the
// U6; lifting it sets "online".
//
// A controller the agent cannot reach (no inform answered for its window,
// cmd/udeco-ap ctlloss.go) shows as "offline", red and steady: TP-Link's
// own "no internet" state, which conn-indicator would have set had it not
// been stopped at the takeover (the LED otherwise stays on whatever it
// showed last, often steady green). The uplink-loss blink wins over it (the
// more specific fault, and the one a U6 shows); "online" comes back only
// when neither stands (connState).
//
// The "off" event (LED off) has the higher
// priority, so with the LED off conn changes underneath and the LED stays
// dark (nothing here clears "off"); locate (zigbee "identifying") blinks
// green over conn and leaves it as it was. LED on during the hold keeps
// "ap-lost" (actions.go). The hand-back and the agent's stop (ReleaseLED)
// put "online" back. A failed call is logged, never returned: the LED never
// stands in the way of the SSIDs.

const (
	connStateOnline  = "online"
	connStateLost    = "ap-lost"
	connStateOffline = "offline"
)

// connState is the conn state the agent's LED shows (a.mu held): the
// uplink-loss blink, else the controller-loss red, else online.
func (a *Applier) connState() string {
	switch {
	case a.ssidsDown:
		return connStateLost
	case a.ctlLost:
		return connStateOffline
	}
	return connStateOnline
}

// ControllerLost shows (true) or clears (false) the controller-loss red,
// under the uplink-loss blink when that stands (its lifting shows the new
// state). A failed call is logged and returned, and the state stays as it
// was, so the caller's next try makes the call again.
func (a *Applier) ControllerLost(ctx context.Context, lost bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctlLost == lost {
		return nil
	}
	a.ctlLost = lost
	if a.ssidsDown {
		return nil
	}
	if err := a.setConn(ctx, a.connState()); err != nil {
		a.ctlLost = !lost
		return err
	}
	return nil
}

// connCall is the leds daemon call for a conn state.
func connCall(state string) []string {
	return []string{"call", "leds", "conn", `{"state":"` + state + `"}`}
}

// setConn sets the conn state (a.mu held). connRed records that the LED may
// show a red state: it is set before "ap-lost" or "offline" is tried and
// cleared only by an "online" that went through. The error is logged here;
// callers other than ControllerLost drop it.
func (a *Applier) setConn(ctx context.Context, state string) error {
	c := connCall(state)
	if a.o.DryRun {
		a.o.Logf("bcmwifi dry-run: ubus %s", strings.Join(c, " "))
		return nil
	}
	if state != connStateOnline {
		a.connRed = true
	}
	if err := a.run(ctx, append([]string{"ubus"}, c...)...); err != nil {
		a.o.Logf("bcmwifi: LED conn %s: %v", state, err)
		return err
	}
	if state == connStateOnline {
		a.connRed = false
	}
	return nil
}

// ReleaseLED puts the conn state back to "online" when the uplink-loss
// blink or the controller-loss red may be showing (the agent stops: nothing
// would clear it). The hold itself, and the SSIDs, stay as they are.
func (a *Applier) ReleaseLED(ctx context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connRed {
		a.setConn(ctx, connStateOnline)
	}
}
