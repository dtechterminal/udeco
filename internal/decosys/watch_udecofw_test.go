// SPDX-License-Identifier: GPL-2.0-or-later

//go:build udecofw

package decosys

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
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

// kernelLink is br-lan's IPv4 addresses as the kernel keeps them with
// promote_secondaries off (the kernel's default; 0 for all, default and
// br-lan on an X20 running udeco firmware, which does not set it): an
// address added in a primary's network with its mask length is that
// primary's secondary, and deleting a primary deletes its secondaries.
// It answers the watch's ip show, add and del, anything else goes to
// fakeRun. after runs after each of those: the DHCP client acting
// between two of the watch's commands. lease is what the client reports
// (Options.DHCPAddr).
type kernelLink struct {
	*fakeRun
	mu    sync.Mutex
	addrs []kernelAddr
	cmds  []string // the watch's adds and deletes
	lease string
	after func(cmd string)
}

type kernelAddr struct {
	cidr      string
	secondary bool
}

// sameSubnet: a and b are in one network with one mask length.
func sameSubnet(a, b string) bool {
	_, na, _ := net.ParseCIDR(a)
	_, nb, _ := net.ParseCIDR(b)
	return na.String() == nb.String()
}

func (k *kernelLink) add(cidr string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	sec := false
	for _, a := range k.addrs {
		if a.cidr == cidr {
			return errors.New("RTNETLINK answers: File exists")
		}
		sec = sec || !a.secondary && sameSubnet(a.cidr, cidr)
	}
	k.addrs = append(k.addrs, kernelAddr{cidr, sec})
	return nil
}

func (k *kernelLink) del(cidr string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	i := slices.IndexFunc(k.addrs, func(a kernelAddr) bool { return a.cidr == cidr })
	if i < 0 {
		return errors.New("RTNETLINK answers: Cannot assign requested address")
	}
	gone := k.addrs[i]
	k.addrs = slices.DeleteFunc(k.addrs, func(a kernelAddr) bool {
		return a == gone || !gone.secondary && a.secondary && sameSubnet(a.cidr, gone.cidr)
	})
	return nil
}

func (k *kernelLink) have() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var cs []string
	for _, a := range k.addrs {
		cs = append(cs, a.cidr)
	}
	return cs
}

func (k *kernelLink) report(cidr string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lease = cidr
}

// move is the DHCP client's bind to a new lease (dhcpc bind): the new
// address on, reported, then the old one off ("Cannot assign requested
// address" when it is gone already).
func (k *kernelLink) move(to string) {
	old, _ := k.dhcpAddr()
	_ = k.add(to)
	k.report(to)
	_ = k.del(old)
}

func (k *kernelLink) dhcpAddr() (string, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.lease, true
}

func (k *kernelLink) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	var out []byte
	var err error
	switch {
	case cmd == addrShow:
		k.mu.Lock()
		var b strings.Builder
		for _, a := range k.addrs {
			sec := ""
			if a.secondary {
				sec = "secondary "
			}
			fmt.Fprintf(&b, "15: br-lan    inet %s scope global %sbr-lan\\       valid_lft forever preferred_lft forever\n", a.cidr, sec)
		}
		k.mu.Unlock()
		out = []byte(b.String())
	case name == ipBin && len(args) > 2 && args[0] == "addr" && (args[1] == "add" || args[1] == "del"):
		k.mu.Lock()
		k.cmds = append(k.cmds, cmd)
		k.mu.Unlock()
		if args[1] == "add" {
			err = k.add(args[2])
		} else {
			err = k.del(args[2])
		}
	default:
		return k.fakeRun.Run(ctx, name, args...)
	}
	if k.after != nil {
		k.after(cmd)
	}
	return out, err
}

// firmwareLink is watchUnit with br-lan as a kernelLink holding cidrs
// (added in this order), the client's lease lease, the controller at
// 192.168.0.10 and the gateway at 192.168.0.254.
func firmwareLink(t *testing.T, lease string, cidrs ...string) (*kernelLink, *Manager) {
	t.Helper()
	_, r, m := watchUnit(t)
	k := &kernelLink{fakeRun: r, lease: lease}
	for _, c := range cidrs {
		if err := k.add(c); err != nil {
			t.Fatal(err)
		}
	}
	m.o.Run = k
	m.o.DHCPAddr = k.dhcpAddr
	m.o.GatewayIP, m.o.ControllerIP = "192.168.0.254", "192.168.0.10"
	m.o.UnitIP, m.o.LANCIDR = addrIP(lease), "192.168.0.0/24"
	return k, m
}

const delCtl = ipBin + " addr del 192.168.0.10/24 dev br-lan"

func wantLink(t *testing.T, k *kernelLink, what string, want ...string) {
	t.Helper()
	if got := k.have(); !slices.Equal(got, want) {
		t.Errorf("%s: br-lan has %v, want %v (the watch ran %v)", what, got, want, k.cmds)
	}
}

// c19: deleting a forbidden address never puts back a lease the DHCP
// client has just left; nothing on udeco firmware would ever take it off
// again. The lease 192.168.0.50/24 is no secondary of TP-Link's
// 192.168.0.1/22 (another mask length), though the /22 holds it: the
// client moving to another subnet between the delete and the read-back
// took it off, with the client's report and without it.
func TestAddrWatchFirmwareNoStaleLease(t *testing.T) {
	for _, hook := range []bool{true, false} {
		k, m := firmwareLink(t, "192.168.0.50/24", "192.168.0.1/22", "192.168.0.50/24")
		if !hook {
			m.o.DHCPAddr = nil
		}
		k.after = func(cmd string) {
			if cmd == ipBin+" addr del 192.168.0.1/22 dev br-lan" {
				k.move("10.0.0.5/24")
			}
		}
		if _, err := m.Enforce(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantLink(t, k, fmt.Sprintf("DHCPAddr %v", hook), "10.0.0.5/24")
	}
}

// The controller's 192.168.0.10/24 went on first, so the lease
// 192.168.0.50/24 is its secondary and goes with it. The client moves to
// 192.168.0.60/24 between the delete and the read-back: the old lease is
// not put back.
func TestAddrWatchFirmwareSecondaryLeaseMoved(t *testing.T) {
	k, m := firmwareLink(t, "192.168.0.50/24", "192.168.0.10/24", "192.168.0.50/24")
	k.after = func(cmd string) {
		if cmd == delCtl {
			k.move("192.168.0.60/24")
		}
	}
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantLink(t, k, "moved", "192.168.0.60/24")
}

// The client's new lease went on (the controller address's secondary)
// after the pass planned its delete, and goes with it; the client
// reports it and deletes the old one only after: the new lease, not the
// old, is put back.
func TestAddrWatchFirmwareNewLeaseDropped(t *testing.T) {
	k, m := firmwareLink(t, "192.168.0.50/24", "192.168.0.10/24", "192.168.0.50/24")
	added := false
	k.after = func(cmd string) {
		switch {
		case cmd == addrShow && !added:
			added = true
			_ = k.add("192.168.0.60/24")
		case cmd == delCtl:
			k.report("192.168.0.60/24")
			_ = k.del("192.168.0.50/24")
		}
	}
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantLink(t, k, "new lease dropped", "192.168.0.60/24")
}

// The lease is put back and the client moves on meanwhile: its delete of
// the old lease came before the add, so the watch takes it off again.
func TestAddrWatchFirmwareLeaseMovesDuringReAdd(t *testing.T) {
	k, m := firmwareLink(t, "192.168.0.50/24", "192.168.0.10/24", "192.168.0.50/24")
	deleted, moved := false, false
	k.after = func(cmd string) {
		switch {
		case cmd == delCtl:
			deleted = true
		case cmd == addrShow && deleted && !moved: // the read-back
			moved = true
			k.move("192.168.0.60/24")
		}
	}
	if _, err := m.Enforce(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantLink(t, k, "moved during the re-add", "192.168.0.60/24")
}

// With no DHCP activity the lease, the controller address's secondary,
// goes with it and is put back, with the client's report or without it.
func TestAddrWatchFirmwareSecondaryLeaseBack(t *testing.T) {
	for _, hook := range []bool{true, false} {
		k, m := firmwareLink(t, "192.168.0.50/24", "192.168.0.10/24", "192.168.0.50/24")
		if !hook {
			m.o.DHCPAddr = nil
		}
		if _, err := m.Enforce(context.Background()); err != nil {
			t.Fatal(err)
		}
		wantLink(t, k, fmt.Sprintf("DHCPAddr %v", hook), "192.168.0.50/24")
	}
}
