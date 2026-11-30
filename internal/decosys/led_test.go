// SPDX-License-Identifier: GPL-2.0-or-later

package decosys

import (
	"slices"
	"strings"
	"testing"
)

func TestLEDFor(t *testing.T) {
	cases := []struct {
		in   LEDInputs
		want LEDState
	}{
		{LEDInputs{}, LEDPending},
		{LEDInputs{Adopted: true}, LEDConnected},
		{LEDInputs{Adopted: true, ControllerLost: true}, LEDControllerLost},
		{LEDInputs{Adopted: true, ControllerLost: true, RescueOpen: true}, LEDRescue},
		{LEDInputs{Adopted: true, RescueOpen: true, Locate: true}, LEDLocate},
		{LEDInputs{Adopted: true, Booting: true, Locate: true}, LEDBooting},
		{LEDInputs{Booting: true, Upgrading: true}, LEDUpgrading},
		// resetting wins over everything, the LED-off included (the
		// agent's off is cleared by its calls)
		{LEDInputs{Resetting: true, Upgrading: true, Locate: true, Adopted: true}, LEDResetting},
		// an unadopted unit is pending whatever the controller does
		{LEDInputs{ControllerLost: true}, LEDPending},
	}
	for _, c := range cases {
		if got := LEDFor(c.in); got != c.want {
			t.Errorf("LEDFor(%+v) = %s, want %s", c.in, got, c.want)
		}
	}
}

// Every call uses a controller and a state the stock leds daemon knows,
// and only pending adoption's is unverified on a unit.
func TestLEDCalls(t *testing.T) {
	controllers := []string{"init", "conn", "zigbee", "wps", "device", "power", "off"}
	states := []string{"resetting", "upgrading", "identifying", "online", "offline", "ap-lost", "unbound", "done", "off"}
	all := []LEDState{LEDBooting, LEDUpgrading, LEDPending, LEDConnected, LEDControllerLost, LEDLocate, LEDRescue, LEDResetting}
	for _, from := range all {
		for _, to := range all {
			for _, c := range LEDCalls(from, to) {
				if len(c) != 4 || c[0] != "call" || c[1] != "leds" || !slices.Contains(controllers, c[2]) {
					t.Fatalf("%s -> %s: call %q", from, to, c)
				}
				st := strings.TrimSuffix(strings.TrimPrefix(c[3], `{"state":"`), `"}`)
				if !slices.Contains(states, st) {
					t.Fatalf("%s -> %s: state %q not the daemon's", from, to, st)
				}
			}
		}
		if LEDUnverified(from) != (from == LEDPending) {
			t.Errorf("LEDUnverified(%s) = %v", from, LEDUnverified(from))
		}
	}
	if c := LEDCalls(LEDConnected, LEDBooting); c != nil {
		t.Errorf("booting calls %q, want none (the daemon's own pattern)", c)
	}
	got := LEDCalls(LEDPending, LEDConnected)
	want := [][]string{ledEv("init", "done"), ledEv("conn", "online")}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("pending -> connected: %q, want %q", got, want)
	}
	got = LEDCalls(LEDConnected, LEDResetting)
	if len(got) != 2 || got[0][2] != "off" || got[1][2] != "device" {
		t.Errorf("resetting: %q, want the LED-off cleared, then device resetting", got)
	}
	if got := LEDCalls(LEDControllerLost, LEDRescue); len(got) != 1 || got[0][3] != `{"state":"ap-lost"}` {
		t.Errorf("rescue: %q", got)
	}
}

func TestForbiddenUnitAddr(t *testing.T) {
	if !ForbiddenUnitAddr("192.168.0.1", "192.168.0.1", "192.168.0.2") || !ForbiddenUnitAddr("192.168.0.2", "192.168.0.1", "192.168.0.2") {
		t.Error("the gateway's or the controller's address is allowed")
	}
	if ForbiddenUnitAddr("192.168.0.23", "192.168.0.1", "192.168.0.2") || ForbiddenUnitAddr("", "", "") {
		t.Error("another address is forbidden")
	}
	if c, ok := LinkLocalCIDR("5c:e9:31:0a:0b:0c"); !ok || c != "169.254.11.12/16" {
		t.Errorf("LinkLocalCIDR = %q %v", c, ok)
	}
}
