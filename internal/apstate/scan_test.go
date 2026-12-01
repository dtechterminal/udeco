// SPDX-License-Identifier: GPL-2.0-or-later

package apstate

import (
	"os"
	"testing"
	"time"
)

func TestParseScan(t *testing.T) {
	b, err := os.ReadFile("testdata/iw-scan.txt")
	if err != nil {
		t.Fatal(err)
	}
	bss := ParseScan(string(b))
	if len(bss) != 6 {
		t.Fatalf("got %d BSS, want 6", len(bss))
	}
	if bss[0].SSID != "" || bss[0].Channel != 6 || bss[0].Security != "WPA2-Personal (AES/CCMP)" || bss[0].Width != 20 || bss[0].AgeMs != 40 {
		t.Errorf("hidden 2.4 GHz: %+v", bss[0])
	}
	if bss[1].SSID != "neighbour2" || bss[1].Channel != 4 {
		t.Errorf("second: %+v", bss[1])
	}
	v := bss[3]
	if v.Freq != 5180 || v.Channel != 36 || v.Width != 80 || v.CenterFreq != 5210 || v.Signal == 0 {
		t.Errorf("5 GHz VHT80: %+v", v)
	}
}

func TestSpectrum(t *testing.T) {
	before := []ChanSurvey{{Freq: 5180, InUse: true, Active: 1000, Busy: 100}}
	after := []ChanSurvey{{Freq: 5180, InUse: true, Active: 1100, Busy: 150, Noise: -101},
		{Freq: 5200, Active: 50, Busy: 10, Noise: -100}, {Freq: 5220, Active: 50, Busy: 0, Noise: -99},
		{Freq: 5240, Active: 50, Busy: 25, Noise: -102}, {Freq: 5260, Active: 0}}
	sp := Spectrum(SurveyDelta(before, after), "na")
	want := map[[2]int]SpectrumEntry{
		{36, 20}: {36, 20, 5180, 50, -101},
		{40, 20}: {40, 20, 5200, 20, -100},
		{36, 40}: {36, 40, 5190, 40, -100},
		{44, 40}: {44, 40, 5230, 25, -99},
		{36, 80}: {36, 80, 5210, 34, -99},
	}
	got := map[[2]int]SpectrumEntry{}
	for _, e := range sp {
		got[[2]int{e.Channel, e.Width}] = e
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%v: got %+v, want %+v", k, got[k], w)
		}
	}
	ng := Spectrum([]ChanSurvey{{Freq: 2412, Active: 32, Busy: 21}, {Freq: 2437, InUse: true, Active: 100, Busy: 30, Noise: -98}}, "ng")
	if len(ng) != 2 || ng[0].Interference != -98 {
		t.Errorf("missing noise -> in-use floor: %+v", ng)
	}
	if _, ok := got[[2]int{52, 20}]; ok {
		t.Error("a channel the scan didn't visit must be left out")
	}
}

func TestScanTable(t *testing.T) {
	now := time.Unix(1000, 0)
	r := ScanResult{Band: "na", Time: now.Add(-5 * time.Second), BSS: []BSS{
		{BSSID: "5e:11:22:33:44:04", SSID: "home", Freq: 5180, Channel: 36, Width: 80, CenterFreq: 5210, Signal: -60, Security: "wpapsk", AgeMs: 2000},
		{BSSID: "aa:bb:cc:dd:ee:01", SSID: "home", Freq: 5180, Signal: -80},
		{BSSID: "aa:bb:cc:dd:ee:02", SSID: "other", Freq: 5200, Channel: 40, Signal: -97},
		{BSSID: "0a:55:66:77:00:02", SSID: "home", Freq: 5180},
	}}
	rows := ScanTable(r, now, map[string]bool{"0a:55:66:77:00:02": true}, map[string]bool{"home": true},
		map[string]string{"40:11:22:33:44:01": "192.168.1.1"})
	if len(rows) != 2 {
		t.Fatalf("rows: %v", rows)
	}
	if rows[0]["is_unifi"] != true || rows[0]["serialno"] != "40:11:22:33:44:01" || rows[0]["age"] != 7 || rows[0]["rssi"] != 35 {
		t.Errorf("UniFi sibling: %v", rows[0])
	}
	if rows[1]["essid"] != "other" || rows[1]["is_unifi"] != false || rows[1]["rssi"] != 0 {
		t.Errorf("neighbour: %v", rows[1])
	}
}

// A sibling AP the unit never spoke IP to is only in the bridge FDB: its
// BSS on a site SSID must still be reported (the field case of 2026-12-01:
// two Decos on 5 GHz channel 161 heard each other every minute and sent an
// empty scan_table, so the controller's AP-to-AP readings went stale).
func TestScanTableSiblingFromFDB(t *testing.T) {
	now := time.Unix(1000, 0)
	s := &Snapshot{
		ARP: map[string]string{"1c:6a:1b:5f:15:c1": "192.168.0.1"},
		FDB: []FDBEntry{
			{MAC: "b0:a7:b9:59:28:00", Port: 1},              // Hallway: bridge MAC only
			{MAC: "b4:a7:c6:a9:f4:f3", Port: 1},              // Garage
			{MAC: "b4:a7:c6:a9:f4:f2", Port: 1},              // Garage's second MAC on the wire
			{MAC: "b0:a7:b9:59:27:94", Port: 2, Local: true}, // this unit's own: never a sibling
		},
	}
	lan := LANDevices(s)
	if lan["b0:a7:b9:59:28:00"] != "" || lan["1c:6a:1b:5f:15:c1"] != "192.168.0.1" {
		t.Fatalf("LANDevices: %v", lan)
	}
	if _, ok := lan["b0:a7:b9:59:27:94"]; ok {
		t.Fatalf("LANDevices kept a local FDB entry: %v", lan)
	}
	r := ScanResult{Band: "na", Time: now, BSS: []BSS{
		{BSSID: "be:a7:b9:59:28:05", SSID: "D Tech Terminal", Freq: 5805, Channel: 161, Signal: -62}, // Hallway
		{BSSID: "b4:a7:c6:a9:f4:f5", SSID: "D Tech Terminal", Freq: 5745, Channel: 149, Signal: -80}, // Garage
		{BSSID: "12:34:56:78:9a:bc", SSID: "D Tech Terminal", Freq: 5805, Channel: 161, Signal: -85}, // no LAN device
	}}
	rows := ScanTable(r, now, nil, map[string]bool{"D Tech Terminal": true}, lan)
	if len(rows) != 2 {
		t.Fatalf("rows: %v", rows)
	}
	if rows[0]["bssid"] != "be:a7:b9:59:28:05" || rows[0]["is_unifi"] != true || rows[0]["serialno"] != "b0:a7:b9:59:28:00" {
		t.Errorf("FDB-only sibling: %v", rows[0])
	}
	if rows[1]["bssid"] != "b4:a7:c6:a9:f4:f5" || rows[1]["is_unifi"] != false || rows[1]["serialno"] != nil {
		t.Errorf("sibling with two MACs: reported, but no single device: %v", rows[1])
	}
	// with an IP on one of its MACs, that one is the device
	lan["b4:a7:c6:a9:f4:f3"] = "192.168.0.51"
	if dev, sib := SiblingDevice("b4:a7:c6:a9:f4:f5", lan); !sib || dev != "b4:a7:c6:a9:f4:f3" {
		t.Errorf("SiblingDevice with one ARP match = %q, %v", dev, sib)
	}
}

func TestSplitBands(t *testing.T) {
	res := SplitBands([]BSS{{BSSID: "a", Freq: 2412}, {BSSID: "b", Freq: 5745}, {BSSID: "c", Freq: 5180}},
		[]ChanSurvey{{Freq: 2412, Active: 46, Busy: 23, Noise: -105}, {Freq: 5180, Active: 46, Busy: 0, Noise: -100}}, time.Unix(1, 0))
	if len(res["ng"].BSS) != 1 || len(res["na"].BSS) != 2 || len(res["ng"].Spectrum) != 1 || res["ng"].Spectrum[0].Utilization != 50 || len(res["na"].Spectrum) != 1 {
		t.Errorf("split: %+v", res)
	}
}

// ChannelFreq picks the band by a frequency in it; FreqChannel is its
// reverse, channel 14 included.
func TestChannelFreq(t *testing.T) {
	for _, c := range []struct{ ch, ref, want int }{
		{1, 2412, 2412}, {6, 2412, 2437}, {13, 2462, 2472}, {14, 2412, 2484},
		{36, 5180, 5180}, {36, 5000, 5180}, {100, 5745, 5500}, {165, 5180, 5825},
		{14, 5180, 5070}, {36, 2412, 2587}, // the band is ref's, whatever the channel
	} {
		if got := ChannelFreq(c.ch, c.ref); got != c.want {
			t.Errorf("ChannelFreq(%d, %d) = %d, want %d", c.ch, c.ref, got, c.want)
		}
	}
	for _, c := range []struct{ ch, ref int }{{1, 2412}, {11, 2412}, {14, 2412}, {36, 5180}, {149, 5180}, {165, 5180}} {
		if got := FreqChannel(ChannelFreq(c.ch, c.ref)); got != c.ch {
			t.Errorf("FreqChannel(ChannelFreq(%d, %d)) = %d", c.ch, c.ref, got)
		}
	}
}
