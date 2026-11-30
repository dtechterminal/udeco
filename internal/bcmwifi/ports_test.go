// SPDX-License-Identifier: GPL-2.0-or-later

package bcmwifi

import (
	"context"
	"slices"
	"testing"

	"github.com/dtechterminal/udeco/internal/unit"
)

// The uplink (eth1 in the fake: the only br-lan eth port with carrier),
// its VLAN devices and anything that is not an Ethernet port are never
// handed to the port code.
func TestPortMethodsRefuseUplink(t *testing.T) {
	ctx := context.Background()
	f := newFakeDev(t)
	a := newTestApplier(f, false)
	applyOK(t, a, twoSSIDs())
	if err := a.PortToBridge(ctx, "eth1", 30); err == nil {
		t.Error("the uplink moved to a VLAN bridge")
	}
	if err := a.PortToBridge(ctx, "eth1", -1); err == nil {
		t.Error("the uplink taken out of its bridge")
	}
	if _, err := a.EnsurePortVLAN(ctx, "eth1", 30); err == nil {
		t.Error("a port VLAN device made on the uplink")
	}
	if err := a.DelPortVLAN(ctx, "eth1.20"); err == nil {
		t.Error("the uplink's VLAN device deleted")
	}
	if err := a.PortToBridge(ctx, "wl02", 30); err == nil {
		t.Error("a vif moved as a port")
	}
	if err := a.PortToBridge(ctx, "eth1", 0); err != nil {
		t.Errorf("the uplink refused into br-lan: %v", err)
	}
	if a.bridgeOf("eth1") != unit.LANBridge {
		t.Errorf("eth1 in %q", a.bridgeOf("eth1"))
	}
}

// A LAN port on a native VLAN (eth0 in br-v30, with the uplink's eth1.30)
// and a tagged VLAN (eth0.40 in br-v40) survive a Wi-Fi apply whose SSIDs
// use neither VLAN; once the ports drop them, pruning puts eth0 back in
// br-lan before the bridge goes, and deletes eth0.40.
func TestPortVLANsKeptByWifiPlan(t *testing.T) {
	ctx := context.Background()
	f := newFakeDev(t)
	a := newTestApplier(f, false)
	applyOK(t, a, twoSSIDs())
	a.SetPortDevs([]string{"eth0.40"})
	a.SetPortVLANs(map[int]bool{30: true, 40: true})
	if err := a.PortToBridge(ctx, "eth0", 30); err != nil {
		t.Fatal(err)
	}
	dev, err := a.EnsurePortVLAN(ctx, "eth0", 40)
	if err != nil || dev != "eth0.40" {
		t.Fatalf("EnsurePortVLAN: %q %v", dev, err)
	}
	if a.bridgeOf("eth0") != "br-v30" || a.bridgeOf("eth1.30") != "br-v30" || a.bridgeOf("eth0.40") != "br-v40" || a.bridgeOf("eth1.40") != "br-v40" {
		t.Fatalf("eth0 %q eth1.30 %q eth0.40 %q eth1.40 %q", a.bridgeOf("eth0"), a.bridgeOf("eth1.30"), a.bridgeOf("eth0.40"), a.bridgeOf("eth1.40"))
	}
	if got := a.PortVLANDevs("eth0"); len(got) != 1 || got[40] != "eth0.40" {
		t.Errorf("PortVLANDevs %v", got)
	}
	p, err := a.Plan(ctx, twoSSIDs())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if a.bridgeOf("eth0") != "br-v30" || a.bridgeOf("eth0.40") != "br-v40" {
		t.Fatalf("after the Wi-Fi apply: eth0 %q eth0.40 %q\n%s", a.bridgeOf("eth0"), a.bridgeOf("eth0.40"), p)
	}
	if _, err := a.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if a.bridgeOf("eth0") != "br-v30" || a.bridgeOf("eth0.40") != "br-v40" {
		t.Fatalf("after a tick: eth0 %q eth0.40 %q", a.bridgeOf("eth0"), a.bridgeOf("eth0.40"))
	}
	a.SetPortVLANs(nil)
	if err := a.PruneVLANs(ctx); err != nil {
		t.Fatal(err)
	}
	if a.bridgeOf("eth0") != unit.LANBridge || a.netdevExists("br-v30") || a.netdevExists("eth0.40") || a.netdevExists("br-v40") {
		t.Errorf("after the prune: eth0 %q br-v30 %v eth0.40 %v br-v40 %v", a.bridgeOf("eth0"),
			a.netdevExists("br-v30"), a.netdevExists("eth0.40"), a.netdevExists("br-v40"))
	}
	if !slices.Contains(a.vlanBridges(), 20) {
		t.Error("the SSIDs' br-v20 pruned")
	}
}

// The hand-back deletes every VLAN bridge: a LAN port on a native VLAN goes
// back into br-lan, not into no bridge.
func TestHandBackPutsPortOnLAN(t *testing.T) {
	ctx := context.Background()
	f := newFakeDev(t)
	a := newTestApplier(f, false)
	applyOK(t, a, twoSSIDs())
	a.SetPortVLANs(map[int]bool{30: true})
	if err := a.PortToBridge(ctx, "eth0", 30); err != nil {
		t.Fatal(err)
	}
	if err := a.HandBack(ctx); err != nil {
		t.Fatal(err)
	}
	if a.bridgeOf("eth0") != unit.LANBridge || a.netdevExists("br-v30") {
		t.Errorf("after the hand-back: eth0 in %q, br-v30 %v", a.bridgeOf("eth0"), a.netdevExists("br-v30"))
	}
}

// While the uplink is briefly the LAN port (eth0), the SSIDs' VLAN 20 gets
// eth0.20; once the uplink is eth1 again that device goes, while the
// tagged device the port wants (eth0.40) stays.
func TestUplinkFlapLeavesNoSSIDVLANOnPort(t *testing.T) {
	ctx := context.Background()
	f := newFakeDev(t)
	a := newTestApplier(f, false)
	applyOK(t, a, twoSSIDs())
	a.SetPortDevs([]string{"eth0.40"})
	a.SetPortVLANs(map[int]bool{40: true})
	if _, err := a.EnsurePortVLAN(ctx, "eth0", 40); err != nil {
		t.Fatal(err)
	}
	a.SetUplink("eth0")
	p, err := a.Plan(ctx, twoSSIDs())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if a.bridgeOf("eth0.20") != "br-v20" {
		t.Fatalf("eth0 as the uplink: eth0.20 in %q", a.bridgeOf("eth0.20"))
	}
	a.SetUplink("eth1")
	if p, err = a.Plan(ctx, twoSSIDs()); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if a.netdevExists("eth0.20") || a.bridgeOf("eth1.20") != "br-v20" || a.bridgeOf("eth0.40") != "br-v40" {
		t.Errorf("uplink back on eth1: eth0.20 exists %v, eth1.20 in %q, eth0.40 in %q", a.netdevExists("eth0.20"), a.bridgeOf("eth1.20"), a.bridgeOf("eth0.40"))
	}
}
