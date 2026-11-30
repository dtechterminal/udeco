// SPDX-License-Identifier: GPL-2.0-or-later

package decosys

// The status LED in UniFi terms (docs/deco/firmware-design.md §10), on the
// Deco's leds daemon (/usr/bin/leds, kept running). The daemon is driven
// by events, `ubus call leds <controller> {"state":"<state>"}`; the
// controllers and states below are the ones the 1.3.0 image's daemon
// knows (its strings: init, conn, zigbee, wps, device, power, wifi2g,
// wifi5g; powering, resetting, upgrading, fail, success, identifying,
// online, offline, ap-lost, unbound, binding, retry, done).
//
// The map is conservative: every state but one uses a call that was seen
// working on a unit or that the stock image itself makes:
//
//   - conn online (green, steady), conn offline (red, steady), conn
//     ap-lost (red, blink) and zigbee identifying (green, blink): checked
//     on units, 2026-11-19/20 (bcmwifi actions.go, uplinkled.go);
//   - device resetting: stock /etc/rc.button/reset; device upgrading:
//     stock /lib/upgrade/pre-upgrade;
//   - off off / off done (LED off and back): checked on units.
//
// The exception is pending adoption: the daemon has no white, and the
// design's "slow blue pulse" is TP-Link's own ready-for-setup pattern,
// which the daemon's init controller most likely shows for "unbound"
// (TP-Link's cloud term for a Deco bound to no account). That call is not
// verified on a unit (firmware-design.md §13 q7): a daemon that does not
// know it fails the call, the agent logs it, and the LED keeps the state
// it had. Leaving pending adoption sends init done.
//
// Booting shows nothing of ours: the daemon's own power-on pattern stays
// until the agent knows more. The controller's LED override and LED off
// win over all of this but resetting: the daemon's off event has the
// higher priority (the agent's LED off), and Resetting clears it first.

// LEDState is the UniFi state the LED shows.
type LEDState string

const (
	LEDBooting        LEDState = "booting"
	LEDUpgrading      LEDState = "upgrading"
	LEDPending        LEDState = "pending"   // factory default, pending adoption
	LEDConnected      LEDState = "connected" // adopted, the controller answers
	LEDControllerLost LEDState = "controller-lost"
	LEDLocate         LEDState = "locate"
	LEDRescue         LEDState = "rescue" // the rescue SSH is open
	LEDResetting      LEDState = "resetting"
)

// LEDInputs are what the LED state is decided from.
type LEDInputs struct {
	Resetting, Upgrading bool
	Booting              bool // the boot gate has not opened yet
	Locate               bool
	RescueOpen           bool
	Adopted              bool
	ControllerLost       bool // adopted and no inform answered for the window
}

// LEDFor picks the state, highest priority first: resetting, upgrading,
// booting, locate, rescue open, controller lost, pending adoption,
// connected.
func LEDFor(in LEDInputs) LEDState {
	switch {
	case in.Resetting:
		return LEDResetting
	case in.Upgrading:
		return LEDUpgrading
	case in.Booting:
		return LEDBooting
	case in.Locate:
		return LEDLocate
	case in.RescueOpen:
		return LEDRescue
	case !in.Adopted:
		return LEDPending
	case in.ControllerLost:
		return LEDControllerLost
	}
	return LEDConnected
}

// LEDUnverified reports the states whose call has not been seen working
// on a unit (see the package comment above).
func LEDUnverified(s LEDState) bool { return s == LEDPending }

// ledEv is a leds daemon call, as ubus arguments.
func ledEv(controller, state string) []string {
	return []string{"call", "leds", controller, `{"state":"` + state + `"}`}
}

// LEDCalls are the ubus calls (arguments after "ubus") that move the LED
// from state from to state to; nil when nothing is to be called. Leaving
// pending adoption ends the init controller's state (init done) before
// the new one is set.
func LEDCalls(from, to LEDState) [][]string {
	var calls [][]string
	if from == LEDPending && to != LEDPending {
		calls = append(calls, ledEv("init", "done"))
	}
	if from == LEDLocate && to != LEDLocate {
		calls = append(calls, ledEv("zigbee", "done"))
	}
	switch to {
	case LEDBooting:
	case LEDResetting:
		calls = append(calls, ledEv("off", "done"), ledEv("device", "resetting"))
	case LEDUpgrading:
		calls = append(calls, ledEv("device", "upgrading"))
	case LEDPending:
		calls = append(calls, ledEv("init", "unbound"))
	case LEDConnected:
		calls = append(calls, ledEv("conn", "online"))
	case LEDControllerLost:
		calls = append(calls, ledEv("conn", "offline"))
	case LEDLocate:
		calls = append(calls, ledEv("zigbee", "identifying"))
	case LEDRescue:
		calls = append(calls, ledEv("conn", "ap-lost"))
	}
	return calls
}
