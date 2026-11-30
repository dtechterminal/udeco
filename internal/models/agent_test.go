// SPDX-License-Identifier: GPL-2.0-or-later

package models

import "testing"

// A Deco may be reported as a U6-Mesh-Pro (UniFi shows its two ports);
// its transmit power stays the U6-Lite's, the hardware's, not the Mesh
// Pro's catalogue 22/26 dBm.
func TestDecoAgentProfileU6MP(t *testing.T) {
	m, ok := Lookup(ModelU6MP)
	if !ok {
		t.Fatal("U6MP not in the catalogue")
	}
	p, ok := DecoAgentProfile(m, nil)
	if !ok || p.Model != ModelU6MP || p.Display != "U6-Mesh-Pro" {
		t.Fatalf("profile %+v ok %v", p, ok)
	}
	if p.Radios["ng"].MaxTx != 20 || p.Radios["na"].MaxTx != 25 || p.Radios["na"].NSS != 2 {
		t.Errorf("radios %+v", p.Radios)
	}
	if p.FWCaps&(FWCapQCASwitch|FWCapOWRTSwitch) != 0 {
		t.Errorf("switch caps claimed: %#x", p.FWCaps)
	}
	if u, _ := Lookup(ModelUAL6); u.Code != "" {
		if q, _ := DecoAgentProfile(u, nil); q.Radios["na"].MaxTx != 25 || q.Radios["ng"].MaxTx != 20 {
			t.Errorf("UAL6 radios changed: %+v", q.Radios)
		}
	}
	if _, ok := DecoAgentProfile(Model{Code: "U7PG2"}, nil); ok {
		t.Error("U7PG2 accepted for a Deco")
	}
}
