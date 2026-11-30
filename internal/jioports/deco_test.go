// SPDX-License-Identifier: GPL-2.0-or-later

package jioports

import (
	"context"
	"fmt"
	"strconv"
	"testing"
)

// The Deco as a U6 In-Wall: lan_port is front port 1, the other Ethernet
// port the rear port 5, front ports 2-4 absent.
func TestDecoLayout(t *testing.T) {
	l := Deco("eth0", "eth1")
	for idx, want := range map[int]string{1: "eth0", 2: "", 3: "", 4: "", 5: "eth1"} {
		phys := l.Phys(idx)
		if got := l.Untagged(phys); got != want || (want == "") != (phys == 0) || (phys != 0 && l.Idx(phys) != idx) {
			t.Errorf("UniFi port %d: unit port %d dev %q, want %q", idx, phys, got, want)
		}
	}
	if l.Parent(1) != "eth0" || l.UplinkPhys != 5 || l.UplinkIdx != 5 || l.NumPorts != 5 || len(l.LANPorts) != 1 || l.LANPorts[0] != 1 {
		t.Errorf("layout %+v", l)
	}
	rows := Rows(RowsInput{Layout: l, Links: map[int]Link{1: {Up: true, Speed: 100, FullDuplex: true}, 5: {Up: true, Speed: 1000, FullDuplex: true}},
		Locked: func(p int) bool { return p == 5 }})
	if len(rows) != 5 {
		t.Fatalf("%d rows", len(rows))
	}
	r1, r2, r5 := rows[0], rows[1], rows[4]
	if r1["ifname"] != "eth0" || r1["up"] != true || r1["speed"] != 100 || r1["attr_no_edit"] != false || r1["is_uplink"] != false {
		t.Errorf("port 1 %v", r1)
	}
	if _, has := r2["ifname"]; has || r2["up"] != false || r2["attr_no_edit"] != true {
		t.Errorf("port 2 %v", r2)
	}
	if r5["ifname"] != "eth1" || r5["is_uplink"] != true || r5["name"] != "PoE In + Data" || r5["attr_no_edit"] != true {
		t.Errorf("port 5 %v", r5)
	}
}

// decoBridger: the Deco's br-lan with eth0 and eth1, eth1 the uplink.
type decoBridger struct {
	fakeBridger
}

func newDecoBridger() *decoBridger {
	b := &decoBridger{fakeBridger{br: map[string]string{"eth0": "br-lan", "eth1": "br-lan"}, fail: map[string]bool{}}}
	return b
}

func (b *decoBridger) LANBridge() string { return "br-lan" }
func (b *decoBridger) PortToBridge(_ context.Context, dev string, vid int) error {
	if dev == "eth1" {
		return fmt.Errorf("%s is the uplink", dev)
	}
	b.ops = append(b.ops, fmt.Sprintf("bridge %s %d", dev, vid))
	switch {
	case vid < 0:
		b.br[dev] = ""
	case vid == 0:
		b.br[dev] = "br-lan"
	default:
		b.br[dev] = "br-v" + strconv.Itoa(vid)
	}
	return nil
}

func (b *decoBridger) DelPortVLAN(_ context.Context, dev string) error {
	if dev == "eth1" || len(dev) > 5 && dev[:5] == "eth1." {
		return fmt.Errorf("%s is on the uplink", dev)
	}
	delete(b.br, dev)
	b.ops = append(b.ops, "del "+dev)
	return nil
}

// The Manager on the Deco's layout moves eth0 (port 1, unlocked) to its
// native VLAN and tags another on it, back to the LAN on the default, and
// never touches a port that is the tracked uplink.
func TestDecoManagerApply(t *testing.T) {
	ctx := context.Background()
	b := newDecoBridger()
	up := "eth1"
	m := New(Options{B: b, Layout: Deco("eth0", "eth1"), Unlocked: []int{1}, Uplink: func() string { return up }})
	r := m.Apply(ctx, want(map[int]PortWant{1: {Native: 30, Tagged: []int{40}}}))
	if b.br["eth0"] != "br-v30" || b.br["eth0.40"] != "br-v40" || r.Failed[1] != nil {
		t.Fatalf("eth0 %q eth0.40 %q failed %v ops %v", b.br["eth0"], b.br["eth0.40"], r.Failed, b.ops)
	}
	m.Apply(ctx, want(map[int]PortWant{1: {}}))
	if b.br["eth0"] != "br-lan" || b.Exists("eth0.40") {
		t.Fatalf("back to default: eth0 %q eth0.40 exists %v", b.br["eth0"], b.Exists("eth0.40"))
	}
	// the uplink moved to eth0: port 1 is left alone
	up = "eth0"
	b.ops = nil
	m.Apply(ctx, want(map[int]PortWant{1: {Native: 30}}))
	if b.br["eth0"] != "br-lan" || len(b.ops) != 0 {
		t.Errorf("port 1 changed while it is the uplink: %q ops %v", b.br["eth0"], b.ops)
	}
	// locked unless ports_unlocked names it
	up = "eth1"
	b2 := newDecoBridger()
	m2 := New(Options{B: b2, Layout: Deco("eth0", "eth1"), Uplink: func() string { return up }})
	m2.Apply(ctx, want(map[int]PortWant{1: {Native: 30}}))
	if b2.br["eth0"] != "br-lan" || len(b2.ops) != 0 {
		t.Errorf("locked port 1 changed: %q ops %v", b2.br["eth0"], b2.ops)
	}
}

// devSetter records SetPortDevs.
type devSetter struct {
	*decoBridger
	devs []string
}

func (d *devSetter) SetPortDevs(devs []string) { d.devs = devs }

// The uplink moving onto port 1 while it is on a VLAN puts it back in the
// LAN bridge (Apply, and Restore from the loss watchdog, which OffLAN
// lists it for); a port the loop guard holds out is not moved; Prepare
// names exactly the tagged devices the ports want.
func TestDecoUplinkBackHeldAndDevs(t *testing.T) {
	ctx := context.Background()
	b := &devSetter{decoBridger: newDecoBridger()}
	up, held := "eth1", false
	m := New(Options{B: b, Layout: Deco("eth0", "eth1"), Unlocked: []int{1}, Uplink: func() string { return up },
		Held: func(dev string) bool { return held && dev == "eth0" }})
	m.Apply(ctx, want(map[int]PortWant{1: {Native: 30, Tagged: []int{40, 50}}}))
	if b.br["eth0"] != "br-v30" || len(b.devs) != 2 || b.devs[0] != "eth0.40" || b.devs[1] != "eth0.50" {
		t.Fatalf("eth0 %q devs %v", b.br["eth0"], b.devs)
	}
	up = "eth0"
	if off := m.OffLAN(); len(off) != 1 || off[0] != 1 {
		t.Errorf("OffLAN %v with the uplink on a VLAN", off)
	}
	r := m.Restore(ctx)
	if b.br["eth0"] != "br-lan" || r.Failed[1] != nil {
		t.Fatalf("Restore: eth0 %q failed %v", b.br["eth0"], r.Failed)
	}
	b.br["eth0"] = "br-v30"
	m.Apply(ctx, want(map[int]PortWant{1: {Native: 30}}))
	if b.br["eth0"] != "br-lan" || len(b.devs) != 0 {
		t.Fatalf("Apply: the uplink eth0 in %q, devs %v", b.br["eth0"], b.devs)
	}
	up, held = "eth1", true
	b.br["eth0"], b.ops = "", nil
	m.Apply(ctx, want(map[int]PortWant{1: {Native: 30}}))
	if b.br["eth0"] != "" || len(b.ops) != 0 || len(m.OffLAN()) != 0 {
		t.Errorf("held port moved: %q ops %v OffLAN %v", b.br["eth0"], b.ops, m.OffLAN())
	}
}
