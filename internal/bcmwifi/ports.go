// SPDX-License-Identifier: GPL-2.0-or-later

package bcmwifi

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/dtechterminal/udeco/internal/unit"
)

// Port VLAN bridging for internal/jioports (the Deco reported as a U6
// In-Wall, jioports.Deco). The Deco's Ethernet ports are separate netdevs,
// eth0 and eth1: a LAN port's untagged frames are its netdev's own, a
// frame tagged N arrives on <port>.N once that 802.1Q device exists. A
// port's VLANs go into the bridges the VLAN SSIDs use: VLAN N is br-vN,
// which also holds the uplink's <uplink>.N (vlanUpSteps). The uplink port
// and its VLAN devices are never handed over: every method refuses them.
//
// The Wi-Fi plan keeps the ports' VLAN bridges (SetPortVLANs) and the
// tagged devices the ports want (SetPortDevs: any other <port>.N in br-vN
// is taken for an old uplink's and removed, as one made while that port
// was briefly the uplink), and before it deletes a VLAN bridge it puts a
// LAN port's untagged device back into br-lan (vlanDownSteps), so neither
// a Wi-Fi apply nor the hand-back leaves a port in no bridge. The one
// change made to the uplink is putting it back into br-lan (the uplink
// moved onto a port on a VLAN).

// portVLANDevRE: an Ethernet port's 802.1Q device, <port>.N.
var portVLANDevRE = regexp.MustCompile(`^(eth[0-9]+)\.([0-9]{1,4})$`)

// SetPortVLANs tells the applier which VLAN bridges the LAN ports use, so
// the plan keeps them (and makes them, with the uplink's VLAN device) whether
// an SSID uses them or not.
func (a *Applier) SetPortVLANs(vids map[int]bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.portVLANs = map[int]bool{}
	for v, on := range vids {
		if on && v > 0 && v <= 4094 {
			a.portVLANs[v] = true
		}
	}
}

// SetPortDevs names the tagged VLAN devices the LAN ports want
// (<port>.<vid>, jioports Manager.Prepare): the plan keeps exactly these in
// the VLAN bridges besides the uplink's own.
func (a *Applier) SetPortDevs(devs []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.portDevs = map[string]bool{}
	for _, d := range devs {
		if portVLANDevRE.MatchString(d) {
			a.portDevs[d] = true
		}
	}
}

// isPortVLANDev reports whether dev is a tagged VLAN device a LAN port
// wants (a.mu held).
func (a *Applier) isPortVLANDev(dev string) bool { return a.portDevs[dev] }

// LANBridge is the bridge of the untagged LAN.
func (a *Applier) LANBridge() string { return unit.LANBridge }

// BridgeOf is the bridge dev is a member of ("" = none).
func (a *Applier) BridgeOf(dev string) string { return a.bridgeOf(dev) }

// Exists reports whether the network device dev exists.
func (a *Applier) Exists(dev string) bool { return a.netdevExists(dev) }

// portUplink is the uplink port, the one every port method refuses (a.mu
// held). Without a known uplink nothing changes.
func (a *Applier) portUplink() (string, error) {
	up, err := a.uplink()
	if err != nil {
		return "", fmt.Errorf("the uplink port is not known (%v): no port changes", err)
	}
	return up, nil
}

// lanPortDev checks that dev is an Ethernet port's own netdev, not the
// uplink (unless uplinkOK), and exists (a.mu held).
func (a *Applier) lanPortDev(dev, up string, uplinkOK bool) error {
	switch {
	case !ifnameOK(dev) || !strings.HasPrefix(dev, "eth") || strings.Contains(dev, "."):
		return fmt.Errorf("%s is not an Ethernet port", dev)
	case dev == up && !uplinkOK:
		return fmt.Errorf("%s is the uplink port: not changed", dev)
	case !a.netdevExists(dev):
		return fmt.Errorf("%s: no such device", dev)
	}
	return nil
}

// moveSteps moves dev into br ("" = out of every bridge).
func (a *Applier) moveSteps(dev, br string) []Step {
	cur := a.bridgeOf(dev)
	if cur == br {
		return nil
	}
	var st []Step
	if cur != "" {
		st = append(st, Step{Kind: StepBridgeDel, Desc: "detach " + dev + " from " + cur, Port: dev})
	}
	if br != "" {
		st = append(st, Step{Kind: StepBridgeAdd, Desc: "attach " + dev, Bridge: br, Port: dev})
	}
	return st
}

// PortToBridge puts a LAN port's netdev into br-lan (vid 0), into VLAN
// vid's bridge (made, with the uplink's VLAN device, when missing), or into
// no bridge at all (vid < 0: the port's untagged frames go nowhere). The
// uplink is refused, except into br-lan. The flow cache is flushed after
// the change, so no accelerated flow keeps the old path.
func (a *Applier) PortToBridge(ctx context.Context, dev string, vid int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	up, err := a.portUplink()
	if err != nil {
		return err
	}
	if err := a.lanPortDev(dev, up, vid == 0); err != nil {
		return err
	}
	var st []Step
	switch {
	case vid < 0:
		st = a.moveSteps(dev, "")
	case vid == 0:
		st = a.moveSteps(dev, unit.LANBridge)
	case vid > 4094:
		return fmt.Errorf("VLAN %d: want 1-4094", vid)
	default:
		st = append(a.vlanUpSteps(up, vid), a.moveSteps(dev, vlanBridge(vid))...)
	}
	return a.execute(ctx, withFlush(st))
}

// EnsurePortVLAN makes parent.vid (VLAN vid tagged on a LAN port) exist,
// be up and sit in VLAN vid's bridge, and returns its name.
func (a *Applier) EnsurePortVLAN(ctx context.Context, parent string, vid int) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if vid < 2 || vid > 4094 {
		return "", fmt.Errorf("VLAN %d: want 2-4094 (VLAN 1 is the port's untagged LAN)", vid)
	}
	up, err := a.portUplink()
	if err != nil {
		return "", err
	}
	if err := a.lanPortDev(parent, up, false); err != nil {
		return "", err
	}
	dev := parent + "." + itoa(vid)
	st := a.vlanUpSteps(up, vid)
	created := !a.netdevExists(dev)
	if created {
		st = append(st, cmdStep("create VLAN "+itoa(vid)+" on "+parent,
			"ip", "link", "add", "link", parent, "name", dev, "type", "vlan", "id", itoa(vid)))
	}
	st = append(st, a.noIPv6(dev, created)...)
	st = append(st, a.moveSteps(dev, vlanBridge(vid))...)
	if created || !a.ifUp(dev) {
		st = append(st, cmdStep("bring "+dev+" up", "ip", "link", "set", dev, "up"))
	}
	return dev, a.execute(ctx, withFlush(st))
}

// DelPortVLAN removes a LAN port's tagged VLAN device (<port>.N, N > 1).
func (a *Applier) DelPortVLAN(ctx context.Context, dev string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	m := portVLANDevRE.FindStringSubmatch(dev)
	if m == nil || m[2] == "1" {
		return fmt.Errorf("%s is not a port's tagged VLAN device", dev)
	}
	up, err := a.portUplink()
	if err != nil {
		return err
	}
	if m[1] == up {
		return fmt.Errorf("%s is on the uplink port: not changed", dev)
	}
	if !a.netdevExists(dev) {
		return nil
	}
	return a.execute(ctx, withFlush([]Step{cmdStep("delete VLAN device "+dev, "ip", "link", "del", dev)}))
}

// PortVLANDevs lists parent's tagged VLAN devices (parent.N, N > 1) by
// VLAN.
func (a *Applier) PortVLANDevs(parent string) map[int]string {
	out := map[int]string{}
	ents, _ := os.ReadDir(a.fsPath("/sys/class/net"))
	for _, e := range ents {
		m := portVLANDevRE.FindStringSubmatch(e.Name())
		if m == nil || m[1] != parent {
			continue
		}
		if v, err := strconv.Atoi(m[2]); err == nil && v > 1 {
			out[v] = e.Name()
		}
	}
	return out
}

// PruneVLANs removes the VLAN bridges neither the SSIDs the agent owns
// nor the ports use. While the agent owns no Wi-Fi no SSID uses one.
func (a *Applier) PruneVLANs(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.o.DryRun {
		return nil
	}
	keep := a.portVLANsUsed()
	if d := a.current(); d != nil {
		for _, v := range a.layout(*d).VLANs {
			keep[v] = true
		}
	}
	var st []Step
	for _, vid := range a.vlanBridges() {
		if !keep[vid] {
			st = append(st, a.vlanDownSteps(vid)...)
		}
	}
	if len(st) == 0 {
		return nil
	}
	return a.execute(ctx, withFlush(st))
}

// portVLANsUsed is a copy of the ports' VLANs (a.mu held).
func (a *Applier) portVLANsUsed() map[int]bool {
	out := map[int]bool{}
	for v := range a.portVLANs {
		out[v] = true
	}
	return out
}

// planVLANs are the VLAN bridges a plan makes: the SSIDs' and the ports'
// (a.mu held).
func (a *Applier) planVLANs(ssid []int) []int {
	set := a.portVLANsUsed()
	for _, v := range ssid {
		set[v] = true
	}
	out := make([]int, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}
