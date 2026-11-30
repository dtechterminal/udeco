// SPDX-License-Identifier: GPL-2.0-or-later

// Package jioports shows the JioFiber JCOW414's four switch ports in UniFi
// as the ports of a UAP-IW-HD (UHDIW, the in-wall AP with four front ports
// and a rear uplink) and applies the controller's per-port VLANs to them.
//
// The unit (verified read-only on the Garage AP, 2026-11-19):
//
//   - each switch port is a netdev eth0.P (P = the port's label, 1-4; the
//     switch's port P, per /proc/tc3162/eth_portmap's lan_port_map); its
//     carrier and speed files say nothing (carrier 1, speed EINVAL), the
//     link state is in /proc/tc3162/gsw_link_st;
//   - untagged frames of port P arrive tagged VLAN 1 on the 802.1Q device
//     eth0.P.1 (/proc/net/vlan/config), the LAN bridge bdg2's member; a frame
//     tagged N arrives on eth0.P.N once that device exists (verified on the
//     uplink, port 4, where the agent's VLAN SSIDs use eth0.4.N);
//   - port 4 is the uplink to the gateway, port 1 feeds the tenant's router,
//     ports 2 and 3 have never carried traffic.
//
// UniFi numbering (the UHDIW's, from the controller's model table: five
// ports, the rear "PoE In + Data" jack last): ports 1-3 are the unit's
// ports 1-3, UniFi port 4 does not exist on the unit (reported down and not
// editable), UniFi port 5 is the unit's port 4, the uplink.
package jioports

import (
	"slices"
	"strconv"
)

// Layout is a unit's ports as UniFi shows them: an in-wall AP's front
// ports and its rear uplink jack. Unit ports are numbered by Phys; the
// Manager, the port_table and the agent use a Layout and nothing else.
type Layout struct {
	// LANPorts are the unit's ports whose VLANs the controller may set,
	// in order and without a gap (the config's ports_unlocked names them).
	LANPorts []int
	// UplinkPhys is the unit's uplink port, never changed beyond the VLAN
	// devices the VLAN SSIDs put on it; UplinkIdx its UniFi port (the
	// rear jack), NumPorts the model's port count (if_table num_port).
	UplinkPhys, UplinkIdx, NumPorts int
	idx, phys                       func(int) int
	parent, untagged                func(int) string
}

// Idx is the UniFi port index of the unit's port phys (0 = none).
func (l *Layout) Idx(phys int) int { return l.idx(phys) }

// Phys is the unit's port behind UniFi port idx (0 = none on the unit).
func (l *Layout) Phys(idx int) int { return l.phys(idx) }

// Parent is port phys's netdev, the one its tagged VLAN devices
// (Parent.N) hang off.
func (l *Layout) Parent(phys int) string { return l.parent(phys) }

// Untagged is the device that carries port phys's untagged frames: the
// one the LAN bridge (or a native VLAN's bridge) holds.
func (l *Layout) Untagged(phys int) string { return l.untagged(phys) }

const (
	// UplinkPhys is the JCOW414's uplink port; it is never changed beyond
	// the VLAN devices the VLAN SSIDs already put on it.
	UplinkPhys = 4
	// UplinkIdx is the uplink's UniFi port index (the UHDIW's rear jack).
	UplinkIdx = 5
	// MissingIdx is the UHDIW front port the unit does not have.
	MissingIdx = 4
	// NumPorts is the UHDIW's port count (if_table num_port).
	NumPorts = 5
)

// LANPorts are the JCOW414's ports whose VLANs the controller may set.
// Each shows in UniFi under its own number (Idx, Phys).
var LANPorts = []int{1, 2, 3}

// JCOW414 is the JioFiber unit as a UAP-IW-HD (the package comment).
var JCOW414 = &Layout{LANPorts: LANPorts, UplinkPhys: UplinkPhys, UplinkIdx: UplinkIdx, NumPorts: NumPorts,
	idx: Idx, phys: Phys, parent: Parent, untagged: Untagged}

// Idx is the UniFi port index of the JCOW414's port phys (0 = none).
func Idx(phys int) int {
	switch {
	case phys == UplinkPhys:
		return UplinkIdx
	case slices.Contains(LANPorts, phys):
		return phys
	}
	return 0
}

// Phys is the JCOW414's port behind UniFi port idx (0 = none: port 4).
func Phys(idx int) int {
	switch {
	case idx == UplinkIdx:
		return UplinkPhys
	case slices.Contains(LANPorts, idx):
		return idx
	}
	return 0
}

// Parent is the JCOW414 port phys's switch netdev (eth0.P).
func Parent(phys int) string { return "eth0." + strconv.Itoa(phys) }

// Untagged is the JCOW414 port phys's untagged device (eth0.P.1).
func Untagged(phys int) string { return Parent(phys) + ".1" }

// Deco is a Deco X20 as a U6 In-Wall (U6IW: four front ports, the rear
// "PoE In + Data" jack as port 5). Its two Ethernet ports are separate
// netdevs, eth0 and eth1, both in br-lan as the vendor has them: lan is
// UniFi port 1, uplink the rear port 5, and front ports 2-4 do not exist
// on the unit (reported down, not editable). A port's untagged frames are
// its netdev's own, a frame tagged N arrives on <port>.N; the unit's port
// numbers are UniFi's (1 and 5).
func Deco(lan, uplink string) *Layout {
	dev := func(phys int) string {
		switch phys {
		case 1:
			return lan
		case DecoUplink:
			return uplink
		}
		return ""
	}
	on := func(n int) int {
		if n == 1 || n == DecoUplink {
			return n
		}
		return 0
	}
	return &Layout{LANPorts: []int{1}, UplinkPhys: DecoUplink, UplinkIdx: DecoUplink, NumPorts: 5,
		idx: on, phys: on, parent: dev, untagged: dev}
}

// DecoUplink is the Deco's uplink as a U6IW port: the rear jack.
const DecoUplink = 5
