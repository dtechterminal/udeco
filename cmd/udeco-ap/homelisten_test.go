// SPDX-License-Identifier: GPL-2.0-or-later
package main

import (
	"context"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

type homeCol struct {
	collector
	calls []string
}

func (h *homeCol) HomeScan(ctx context.Context, band string) (*apstate.ScanResult, error) {
	h.calls = append(h.calls, band)
	return &apstate.ScanResult{Band: band, Time: time.Now(), BSS: []apstate.BSS{{BSSID: "11:22:33:44:55:77", SSID: "n", Channel: 40}}}, nil
}

// The listen keeps scan_table fed and stays out of the way of controller
// scans and blocked periods.
func TestHomeListenRound(t *testing.T) {
	h := &homeCol{}
	a := &agent{scans: newScanner()}
	a.o.col = h
	a.takeover.Store(true)
	a.homeListenRound(context.Background(), map[string]string{})
	if len(h.calls) != 2 || len(a.scans.results["na"].BSS) != 1 || len(a.scans.results["ng"].BSS) != 1 {
		t.Fatalf("calls %v results %+v", h.calls, a.scans.results)
	}

	h.calls = nil
	a.scans.begin("spectrum-scan", false, true)
	a.homeListenRound(context.Background(), map[string]string{})
	a.scans.end()
	if len(h.calls) != 0 {
		t.Errorf("listened during a controller scan: %v", h.calls)
	}

	a.wifiBusy.Store(true)
	a.homeListenRound(context.Background(), map[string]string{})
	a.wifiBusy.Store(false)
	if len(h.calls) != 0 {
		t.Errorf("listened during a Wi-Fi apply: %v", h.calls)
	}
}

// A sibling Deco heard on the shared 5 GHz channel, known to this unit only
// from the bridge FDB (no ARP entry: the units never speak IP to each
// other), is reported in scan_table. It was left out as a would-be rogue
// on the site SSID, which left the 5 GHz scan_table empty (2026-12-01).
func TestMergeReportsFDBOnlySibling(t *testing.T) {
	now := time.Unix(10_000, 0)
	sc := newScanner()
	sc.addBSS("na", apstate.ScanResult{Band: "na", Time: now, BSS: []apstate.BSS{
		{BSSID: "be:a7:b9:59:28:05", SSID: "D Tech Terminal", Freq: 5805, Channel: 161, Signal: -62},
	}})
	s := &apstate.Snapshot{
		ARP: map[string]string{"1c:6a:1b:5f:15:c1": "192.168.0.1"},
		FDB: []apstate.FDBEntry{{MAC: "b0:a7:b9:59:28:00", Port: 1}},
	}
	f := map[string]any{"radio_table": []map[string]any{{"radio": "na", "name": "wifi1"}}}
	sc.merge(f, s, apstate.CfgInfo{IDs: map[string]string{"D Tech Terminal": "w1"}}, now)
	rows, _ := f["radio_table"].([]map[string]any)[0]["scan_table"].([]map[string]any)
	if len(rows) != 1 || rows[0]["bssid"] != "be:a7:b9:59:28:05" || rows[0]["serialno"] != "b0:a7:b9:59:28:00" || rows[0]["is_ubnt"] != true {
		t.Fatalf("scan_table: %v", rows)
	}
}
