// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package decosys

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// addrCmds is what a pass added to or deleted from br-lan.
func addrCmds(r *fakeRun) []string {
	var got []string
	for _, c := range r.take() {
		if strings.Contains(c, " addr del ") || strings.Contains(c, " addr add ") {
			got = append(got, c)
		}
	}
	return got
}

// udeco firmware: the agent's DHCP client owns the lease and adds a new
// one before it deletes the old (dhcpc bind). An Enforce pass that reads
// br-lan in between, while the agent still has the old lease as UnitIP,
// sees the new one outside LANCIDR: it is never deleted, and once the
// client has taken the old one off, a delete of a forbidden address in
// another prefix does not put the old lease back.
func TestAddrWatchFirmwareLeaseMove(t *testing.T) {
	_, r, m := watchUnit(t)
	r.on(addrShow, ipLine("192.168.0.205/24")+ipLine("10.0.0.5/24"), nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	diff(t, addrCmds(r), nil)

	// the controller's address in another prefix goes; the old lease,
	// gone with the client's delete and not as its secondary, stays gone
	_, r, m = watchUnit(t)
	m.o.GatewayIP, m.o.ControllerIP = "10.0.0.1", "172.16.5.9"
	m.o.UnitIP, m.o.LANCIDR = "10.0.0.5", "10.0.0.0/24"
	r.on(addrShow, ipLine("10.0.0.5/24")+ipLine("172.16.5.9/24")+ipLine("192.168.7.20/24"), nil)
	r.on(addrShow, ipLine("192.168.7.20/24"), nil)
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	diff(t, addrCmds(r), []string{ipBin + " addr del 172.16.5.9/24 dev br-lan"})
}

// udeco firmware: TP-Link's default 192.168.0.1 is never the unit's,
// whatever the gateway's address (the DHCP client refuses it by the same
// constant); on stock firmware the outside-the-LAN rule removes it.
func TestAddrWatchFirmwareTPLinkDefault(t *testing.T) {
	_, r, m := watchUnit(t)
	m.o.GatewayIP, m.o.ControllerIP = "10.0.0.1", "10.0.0.2"
	m.o.UnitIP, m.o.LANCIDR = "10.0.0.5", "10.0.0.0/24"
	r.on(addrShow, ipLine("10.0.0.5/24")+ipLine("192.168.0.1/22"), nil)
	r.on(addrShow, ipLine("10.0.0.5/24"), nil)
	rep, err := m.Enforce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	diff(t, addrCmds(r), []string{ipBin + " addr del 192.168.0.1/22 dev br-lan"})
	if !slices.ContainsFunc(rep.Steps, func(s Step) bool {
		return s.Kind == KindAddr && strings.Contains(s.Reason, "TP-Link's default 192.168.0.1")
	}) {
		t.Errorf("steps %v", rep.Steps)
	}
}
