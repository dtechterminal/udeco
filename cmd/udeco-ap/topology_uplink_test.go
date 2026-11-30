// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"testing"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/models"
)

// The Deco's eth0 row has the wired U6 Pro's key set (docs/reference/u6pro):
// integer byte/packet/error/drop/multicast counters of the real uplink port,
// no wireless keys (signal, rssi, is_mesh_v3), and the inform carries no
// top-level "stat", which a real U6 Pro does not send.
func TestUplinkFieldsU6ProShape(t *testing.T) {
	a := &agent{topo: newTopology()}
	a.topo.uplink = "eth1"
	s := &apstate.Snapshot{MAC: "b0:a7:b9:3e:17:00", IP: "192.168.0.205", Netmask: "255.255.255.0"}
	ports := map[string]apstate.Port{
		"eth0": {Name: "eth0", Up: true, Speed: 100, RxBytes: 1, TxBytes: 1},
		"eth1": {Name: "eth1", Up: true, Speed: 1000, FullDuplex: true,
			RxBytes: 777996335, TxBytes: 68071165, RxPkts: 815350, TxPkts: 203738,
			RxErrors: 1, TxErrors: 2, RxDropped: 3, TxDropped: 4, RxMulticast: 5},
	}
	f := map[string]any{
		"stat":       map[string]any{"user-num_sta": 3},
		"port_table": []map[string]any{{"port_idx": 1}},
		"if_table":   []map[string]any{{"name": "eth0", "signal": 0, "rssi": 0, "is_mesh_v3": false}},
	}
	a.uplinkFields(f, s, ports, "1c:6a:1b:c5:04:c1")

	if _, ok := f["stat"]; ok {
		t.Errorf("stat still sent: %v", f["stat"])
	}
	// both ports, the tracked uplink (eth1) first as "Main"/eth0
	pt, _ := f["port_table"].([]map[string]any)
	if len(pt) != 2 || pt[0]["name"] != "Main" || pt[0]["ifname"] != "eth0" || pt[0]["is_uplink"] != true ||
		pt[0]["speed"] != 1000 || pt[0]["rx_bytes"] != int64(777996335) ||
		pt[1]["name"] != "Secondary" || pt[1]["ifname"] != "eth1" || pt[1]["is_uplink"] != false ||
		pt[1]["port_idx"] != 2 || pt[1]["speed"] != 100 || pt[1]["up"] != true {
		t.Errorf("port_table %v", f["port_table"])
	}
	it, _ := f["if_table"].([]map[string]any)
	if len(it) != 1 {
		t.Fatalf("if_table %v", f["if_table"])
	}
	r := it[0]
	want := map[string]int64{"rx_bytes": 777996335, "tx_bytes": 68071165, "rx_packets": 815350, "tx_packets": 203738,
		"rx_errors": 1, "tx_errors": 2, "rx_dropped": 3, "tx_dropped": 4, "rx_multicast": 5}
	for k, v := range want {
		if got, ok := r[k].(int64); !ok || got != v {
			t.Errorf("if_table[0][%q] = %#v, want int64 %d", k, r[k], v)
		}
	}
	for _, k := range []string{"signal", "rssi", "is_mesh_v3"} {
		if _, ok := r[k]; ok {
			t.Errorf("if_table[0] has wireless key %q", k)
		}
	}
	if r["name"] != "eth0" || r["up"] != true || r["speed"] != 1000 || r["full_duplex"] != true || r["num_port"] != 1 ||
		r["mac"] != s.MAC || f["uplink"] != "eth0" || f["has_eth1"] != true || f["gateway_mac"] != "1c:6a:1b:c5:04:c1" {
		t.Errorf("if_table[0] %v uplink %v has_eth1 %v gateway_mac %v", r, f["uplink"], f["has_eth1"], f["gateway_mac"])
	}
}

// Without a reading of the uplink port the row from apstate stays, still
// single-port and without the wireless keys.
func TestUplinkFieldsNoPortReading(t *testing.T) {
	a := &agent{topo: newTopology()}
	f := map[string]any{"if_table": []map[string]any{{"name": "eth0", "num_port": 2, "signal": 0, "rssi": 0, "is_mesh_v3": false}}}
	a.uplinkFields(f, &apstate.Snapshot{}, nil, "")
	r := f["if_table"].([]map[string]any)[0]
	if r["num_port"] != 1 {
		t.Errorf("num_port %v", r["num_port"])
	}
	for _, k := range []string{"signal", "rssi", "is_mesh_v3"} {
		if _, ok := r[k]; ok {
			t.Errorf("if_table[0] has wireless key %q", k)
		}
	}
}

// Platform jio-mtk: the ports are the switch port devices (eth0.N.1, see
// mtkwifi TestPortsAreSwitchPortDevices) and the uplink is eth0.4.1. The
// if_table eth0 row carries eth0.4.1's 64-bit counters as they are, never
// those of another port, and they keep counting across readings (a total
// above 4 GiB is no 32-bit wrap).
func TestUplinkFieldsJioPortCounters(t *testing.T) {
	root := t.TempDir()
	writeIfindex(t, root, "eth0.4.1", "26")
	a := counterAgent(t, root)
	a.cfg = &Config{Platform: PlatformJio}
	a.topo.uplink = "eth0.4.1"
	s := &apstate.Snapshot{MAC: "b4:a7:c6:17:e3:f3", IP: "192.168.0.51", Netmask: "255.255.255.0"}
	read := func(uptime int64, rx, tx int64) map[string]any {
		t.Helper()
		ports := map[string]apstate.Port{
			"eth0.1.1": {Name: "eth0.1.1", Up: true, Speed: 1000, RxBytes: 20752742692, TxBytes: 45666909354},
			"eth0.2.1": {Name: "eth0.2.1", Up: true, Speed: 0, RxBytes: 0, TxBytes: 18976856502},
			"eth0.4.1": {Name: "eth0.4.1", Up: true, Speed: 1000, FullDuplex: true, RxBytes: rx, TxBytes: tx},
		}
		a.ctr.Begin(uptime)
		f := map[string]any{}
		a.uplinkFields(f, s, ports, "1c:6a:1b:c5:04:c1")
		a.monoIfTable(f)
		return ifRow(f)
	}
	r := read(8207676, 48216226929, 28955672443)
	if r["rx_bytes"] != int64(48216226929) || r["tx_bytes"] != int64(28955672443) || r["name"] != "eth0" {
		t.Fatalf("first reading %v", r)
	}
	r = read(8207736, 48216426627, 28955812289)
	if r["rx_bytes"] != int64(48216426627) || r["tx_bytes"] != int64(28955812289) {
		t.Errorf("second reading %v, want eth0.4.1's counters", r)
	}
}

// anyRows is a JSON-decoded table ([]any) as rows.
func anyRows(v any) []map[string]any {
	l, _ := v.([]any)
	var out []map[string]any
	for _, r := range l {
		if m, ok := r.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// Before the uplink is known both ports go in name order, neither the
// uplink; a port the loop guard took out of br-lan shows disabled with no
// clients; wired clients on the second port are listed.
func TestDecoPortTable(t *testing.T) {
	ports := map[string]apstate.Port{
		"eth0": {Name: "eth0", Up: true, Speed: 1000, BridgePort: 1},
		"eth1": {Name: "eth1", Up: true, Speed: 100, BridgePort: 2},
		"wl0":  {Name: "wl0", Up: true},
	}
	s := &apstate.Snapshot{MAC: "b0:a7:b9:3e:17:00", FDB: []apstate.FDBEntry{{MAC: "aa:bb:cc:00:00:01", Port: 2}}}
	rows := decoPortTable(s, ports, "")
	if len(rows) != 2 || rows[0]["is_uplink"] != false || rows[1]["is_uplink"] != false || rows[0]["ifname"] != "eth0" {
		t.Errorf("no uplink yet: %v", rows)
	}
	rows = decoPortTable(s, ports, "eth0")
	if mt, _ := rows[1]["mac_table"].([]map[string]any); len(mt) != 1 || mt[0]["mac"] != "aa:bb:cc:00:00:01" {
		t.Errorf("wired clients on Secondary: %v", rows[1]["mac_table"])
	}
	p := ports["eth1"]
	p.BridgePort = 0 // the loop guard's brctl delif
	ports["eth1"] = p
	rows = decoPortTable(s, ports, "eth0")
	if rows[1]["enable"] != false || rows[1]["mac_table"] != nil {
		t.Errorf("guarded port: %v", rows[1])
	}
	if rows := decoPortTable(s, map[string]apstate.Port{"eth1": ports["eth1"]}, "eth1"); len(rows) != 1 || rows[0]["is_uplink"] != true {
		t.Errorf("one port: %v", rows)
	}
}

// Reported as a U6-Mesh-Pro, the if_table row counts both ports (UniFi
// draws two); as a U6-Lite it stays one.
func TestUplinkFieldsU6MPNumPort(t *testing.T) {
	ports := map[string]apstate.Port{
		"eth0": {Name: "eth0", Up: true, Speed: 1000, BridgePort: 1},
		"eth1": {Name: "eth1", Up: false, BridgePort: 2},
	}
	s := &apstate.Snapshot{MAC: "b0:a7:b9:59:26:fc", IP: "192.168.0.232"}
	for model, want := range map[string]int{models.ModelUAL6: 1, models.ModelU6MP: 2} {
		a := &agent{topo: newTopology(), cfg: &Config{Model: model}}
		a.topo.uplink = "eth0"
		f := map[string]any{}
		a.uplinkFields(f, s, ports, "")
		it, _ := f["if_table"].([]map[string]any)
		if len(it) != 1 || it[0]["num_port"] != want || len(f["port_table"].([]map[string]any)) != 2 || f["has_eth1"] != true {
			t.Errorf("%s: if_table %v has_eth1 %v", model, f["if_table"], f["has_eth1"])
		}
	}
}

// As a U6 In-Wall the Deco reports five ports: lan_port as front port 1
// with its link and wired clients, 2-4 absent, the uplink as rear port 5.
func TestDecoU6IWPortFields(t *testing.T) {
	ports := map[string]apstate.Port{
		"eth0": {Name: "eth0", Up: true, Speed: 100, FullDuplex: true, BridgePort: 1, RxBytes: 7},
		"eth1": {Name: "eth1", Up: true, Speed: 1000, FullDuplex: true, BridgePort: 2},
	}
	s := &apstate.Snapshot{MAC: "b0:a7:b9:59:26:fc", IP: "192.168.0.232", Ports: []apstate.Port{ports["eth0"], ports["eth1"]}}
	a := &agent{topo: newTopology(), cfg: &Config{Model: models.ModelU6IW, LANPort: "eth0", PortsUnlocked: []int{1}}}
	a.topo.uplink = "eth1"
	f := map[string]any{}
	a.uplinkFields(f, s, ports, "")
	a.portFields(f, s)
	rows, _ := f["port_table"].([]map[string]any)
	if len(rows) != 5 {
		t.Fatalf("port_table %v", f["port_table"])
	}
	if rows[0]["ifname"] != "eth0" || rows[0]["up"] != true || rows[0]["speed"] != 100 || rows[0]["rx_bytes"] != int64(7) || rows[0]["attr_no_edit"] != false {
		t.Errorf("port 1 %v", rows[0])
	}
	if rows[4]["ifname"] != "eth1" || rows[4]["is_uplink"] != true || rows[4]["speed"] != 1000 || rows[4]["attr_no_edit"] != true {
		t.Errorf("port 5 %v", rows[4])
	}
	for _, r := range rows[1:4] {
		if r["up"] != false || r["attr_no_edit"] != true {
			t.Errorf("absent port %v", r)
		}
	}
	it, _ := f["if_table"].([]map[string]any)
	if len(it) != 1 || it[0]["num_port"] != 5 || f["has_eth1"] != false {
		t.Errorf("if_table %v has_eth1 %v", f["if_table"], f["has_eth1"])
	}
}
