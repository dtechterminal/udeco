// SPDX-License-Identifier: GPL-2.0-or-later

package mtkwifi

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

// staRetryText is what the rebuilt MT7603's `show staretry`
// (tools/mt7603/mt7603roam.patch, Show_StaRetry_Proc) logs, with a printk
// level prefix, for two of macDump's stations; 96:97:74:02:d6:8b is not in
// it (a station the table missed).
const staRetryText = "<4>\n" +
	"<4>MAC                AID TxMpdu               TxMpduFail           \n" +
	"<4>FC:3C:D7:31:00:CD  2   4310                 212                  \n" +
	"<4>C0:F8:53:17:23:A7  1   900                  0                    \n"

func TestParseStaRetry(t *testing.T) {
	old := "MAC                AID TxMpdu               TxMpduFail\nFC:3C:D7:31:00:CD  2   1                    1\n"
	got, ok := parseStaRetry(old + "noise\n" + staRetryText +
		"<4>AA:BB:CC:DD:EE:FF  3   5                    9\n" + // more failures than attempts: dropped
		"BA - Send ADDBA request. StartSeq = 1c7,  FrameLen = 33. BufSize = 64\n")
	if !ok {
		t.Fatal("no table found")
	}
	want := map[string]staRetry{"fc:3c:d7:31:00:cd": {4310, 212}, "c0:f8:53:17:23:a7": {900, 0}}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v (the newest table only)", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %+v, want %+v", k, got[k], v)
		}
	}
	// a driver without the command logs nothing (or only other lines)
	if _, ok := parseStaRetry("BA - Send ADDBA request. StartSeq = 1c7\n"); ok {
		t.Error("a log without the table parsed as one")
	}
	// the stacountinfo table is not taken for it
	if _, ok := parseStaRetry(fixture(t, "stacountinfo_ra0.klog")); ok {
		t.Error("stacountinfo parsed as staretry")
	}
}

// retryRig is a collector on a fake 2.4 GHz radio (rai0 down unless up).
func retryRig(t *testing.T, staretry string, rai0 bool) (*klogDev, *clock, *Collector) {
	t.Helper()
	d := newKlogDev(t)
	d.prints["ra0 stainfo"] = macDump
	d.prints["ra0 stacountinfo"] = fixture(t, "stacountinfo_ra0.klog")
	d.prints["ra0 staretry"] = staretry
	if rai0 {
		d.setUp("rai0", true)
		d.prints["rai0 stainfo"] = "<4>MAC                MODE  AID  BSS PSM WMM MIMOPS RSSI0/1/2/3         PhMd        BW       MCS         SGI      STBC      Idle   Rate      QosMap\n<4>sta_cnt=0\n"
	}
	ck := &clock{t: time.Unix(1_000_000, 0)}
	return d, ck, newTestCollector(d, ck, false)
}

func stationsOf(r *apstate.Radio) map[string]apstate.Station {
	out := map[string]apstate.Station{}
	for _, v := range r.VAPs {
		for _, st := range v.Stations {
			out[st.MAC] = st
		}
	}
	return out
}

func countAsks(d *klogDev, what string) int {
	n := 0
	for _, l := range d.iwpriv() {
		if strings.HasSuffix(l, " show "+what) {
			n++
		}
	}
	return n
}

// TestCollectStaRetries: with the rebuilt driver each station's failed MPDU
// attempts are its TxRetries and the radio reports TX counters; a reading
// that misses a station, or fails, keeps the last counts.
func TestCollectStaRetries(t *testing.T) {
	d, ck, c := retryRig(t, staRetryText, true)
	ctx := context.Background()
	s, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ng := radioOf(s, "ng")
	if ng.NoTxCounters {
		t.Fatal("2.4 GHz with staretry: NoTxCounters")
	}
	if !radioOf(s, "na").NoTxCounters {
		t.Error("5 GHz (no staretry on the MT7663): TX counters reported")
	}
	if n := countAsks(d, "staretry"); n != 1 {
		t.Errorf("%d staretry asks, want 1 (ra0 only)", n)
	}
	stas := stationsOf(ng)
	if st := stas["fc:3c:d7:31:00:cd"]; st.TxRetries != 212 || st.TxFailed != 0 || st.TxPackets != 333 {
		t.Errorf("fc:3c:d7:31:00:cd = %+v, want 212 retries of 333 packets", st)
	}
	if st := stas["96:97:74:02:d6:8b"]; st.TxRetries != 0 {
		t.Errorf("a station without a staretry row got retries: %+v", st)
	}

	// the next reading misses the station, then one fails outright: its
	// last counts stand (a drop would read as a new association)
	d.prints["ra0 staretry"] = "<4>MAC                AID TxMpdu               TxMpduFail\n"
	c.Invalidate()
	ck.t = ck.t.Add(time.Second)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if st := stationsOf(radioOf(s, "ng"))["fc:3c:d7:31:00:cd"]; st.TxRetries != 212 {
		t.Errorf("after a reading without it: %+v", st)
	}
	d.prints["ra0 staretry"] = ""
	c.Invalidate()
	ck.t = ck.t.Add(time.Second)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	ng = radioOf(s, "ng")
	if st := stationsOf(ng)["fc:3c:d7:31:00:cd"]; st.TxRetries != 212 || ng.NoTxCounters {
		t.Errorf("after a failed reading: %+v, NoTxCounters %v", st, ng.NoTxCounters)
	}
	if n := countAsks(d, "staretry"); n != 3 {
		t.Errorf("%d staretry asks, want 3 (a driver that has it is asked every reading)", n)
	}
}

// TestCollectNoStaRetry: Jio's own driver has no `show staretry`: the
// 2.4 GHz radio reports no TX counters (UniFi then shows no retries rather
// than 0 %), and the driver is asked again only every staRetryRecheck.
func TestCollectNoStaRetry(t *testing.T) {
	d, ck, c := retryRig(t, "", false)
	ctx := context.Background()
	s, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ng := radioOf(s, "ng")
	if !ng.NoTxCounters {
		t.Error("no staretry: TX counters reported")
	}
	for _, st := range stationsOf(ng) {
		if st.TxRetries != 0 {
			t.Errorf("%s: retries %d without staretry", st.MAC, st.TxRetries)
		}
	}
	for i := 0; i < 3; i++ {
		c.Invalidate()
		ck.t = ck.t.Add(time.Minute)
		if _, err = c.Collect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := countAsks(d, "staretry"); n != 1 {
		t.Errorf("%d staretry asks within staRetryRecheck, want 1", n)
	}
	// the module was swapped (a reboot with the rebuilt driver would start
	// a new agent; this is the safety net): asked again, and used
	d.prints["ra0 staretry"] = staRetryText
	c.Invalidate()
	ck.t = ck.t.Add(staRetryRecheck)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if n := countAsks(d, "staretry"); n != 2 {
		t.Errorf("%d staretry asks after staRetryRecheck, want 2", n)
	}
	if ng := radioOf(s, "ng"); ng.NoTxCounters || stationsOf(ng)["fc:3c:d7:31:00:cd"].TxRetries != 212 {
		t.Errorf("after the recheck: NoTxCounters %v, %+v", ng.NoTxCounters, stationsOf(ng)["fc:3c:d7:31:00:cd"])
	}
}

// TestInformStaRetries: what the controller gets for a Garage client. With
// the rebuilt driver: retries and attempts (packets + retries), so UniFi's
// TX retries reads 212 / (333 + 212) ≈ 39 %; without it: no retry fields at
// all (UniFi shows none, not 0 %).
func TestInformStaRetries(t *testing.T) {
	row := func(staretry string) map[string]any {
		t.Helper()
		_, _, c := retryRig(t, staretry, false)
		s, err := c.Collect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		f := s.Fields(nil, apstate.CfgInfo{}, nil)
		for _, v := range f["vap_table"].([]map[string]any) {
			for _, st := range v["sta_table"].([]map[string]any) {
				if st["mac"] == "fc:3c:d7:31:00:cd" {
					return st
				}
			}
		}
		t.Fatal("fc:3c:d7:31:00:cd not in the inform")
		return nil
	}
	num := func(v any) int64 {
		switch x := v.(type) {
		case int64:
			return x
		case int:
			return int64(x)
		}
		t.Fatalf("not a number: %#v", v)
		return 0
	}
	st := row(staRetryText)
	if num(st["tx_retries"]) != 212 || num(st["wifi_tx_attempts"]) != 333+212 || num(st["wifi_tx_dropped"]) != 0 {
		t.Errorf("with staretry: tx_retries %v wifi_tx_attempts %v wifi_tx_dropped %v", st["tx_retries"], st["wifi_tx_attempts"], st["wifi_tx_dropped"])
	}
	st = row("")
	for _, k := range []string{"tx_retries", "wifi_tx_attempts", "wifi_tx_dropped", "tx_combined_retries"} {
		if v, ok := st[k]; ok {
			t.Errorf("without staretry: %s = %v reported", k, v)
		}
	}
}
