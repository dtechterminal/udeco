// SPDX-License-Identifier: GPL-2.0-or-later

package mtkwifi

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

// txStatText is /proc/udeco_txstat (tools/udeco_txstat) for two of
// macDump's stations; 96:97:74:02:d6:8b is not in it.
const txStatText = "udeco_txstat 1 dev=rai0 stations=2 queries=4 failed=0\n" +
	"fc:3c:d7:31:00:cd 2 1 12 1 100 10 2 900\n" +
	"c0:f8:53:17:23:a7 1 2 0 0 0 0 2 50\n"

func TestParseTxStat(t *testing.T) {
	got, ok := parseTxStat(txStatText+
		"aa:bb:cc:dd:ee:ff 3 3 1 1 5 9 1 1\n"+ // more failures than attempts: dropped
		"aa:bb:cc:dd:ee:01 3 3 1 1 5 1 1\n"+ // a field short: dropped
		"garbage\n", "rai0")
	if !ok {
		t.Fatal("not parsed")
	}
	want := map[string]txStatRow{
		"fc:3c:d7:31:00:cd": {sumCnt: 100, sumFail: 10, reads: 2, drvSucc: 900},
		"c0:f8:53:17:23:a7": {reads: 2, drvSucc: 50},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %+v, want %+v", k, got[k], v)
		}
	}
	for name, b := range map[string]string{
		"down":         "udeco_txstat 1 dev=rai0 down\n",
		"absent":       "udeco_txstat 1 dev=rai0 absent\n",
		"another dev":  "udeco_txstat 1 dev=ra0 stations=0 queries=0 failed=0\n",
		"another vers": "udeco_txstat 2 dev=rai0 stations=0 queries=0 failed=0\n",
		"empty":        "",
	} {
		if _, ok := parseTxStat(b, "rai0"); ok {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestTxStatCounters: the sampled failure rate scales the driver's
// successes; the counters only grow, through the driver's u32 wrap, and
// start again on a new association.
func TestTxStatCounters(t *testing.T) {
	r := txStatRow{sumCnt: 100, sumFail: 10, reads: 2, drvSucc: 900}
	s := newTxStatSta(r)
	// packets 900 + 90; failures 10 + 900 × 10/90 = 110
	if s.pk != 990 || math.Abs(s.fail-110) > 1e-9 {
		t.Fatalf("start: pk %v fail %v, want 990 110", s.pk, s.fail)
	}
	r2 := txStatRow{sumCnt: 150, sumFail: 15, reads: 3, drvSucc: 1800}
	if !s.advance(r2) {
		t.Fatal("advance refused")
	}
	// + 900 + 45 packets; + 5 + 900 × 15/135 = 105 failures
	if s.pk != 1935 || math.Abs(s.fail-215) > 1e-9 {
		t.Errorf("after: pk %v fail %v, want 1935 215", s.pk, s.fail)
	}
	// the driver's u32 wraps
	s = newTxStatSta(txStatRow{drvSucc: u32Wrap - 10})
	if !s.advance(txStatRow{drvSucc: 5}) || s.pk != u32Wrap+5 {
		t.Errorf("wrap: pk %v, want %d", s.pk, int64(u32Wrap+5))
	}
	// a new association: the module's sums or the driver's count drop
	for name, n := range map[string]txStatRow{
		"module sums": {sumCnt: 1, reads: 1, drvSucc: 1900},
		"driver":      {sumCnt: 150, sumFail: 15, reads: 3, drvSucc: 20},
	} {
		s := newTxStatSta(r2)
		if s.advance(n) {
			t.Errorf("%s dropped: taken as the same association", name)
		}
	}
}

// txStatRig: a collector whose 5 GHz radio has macDump's stations.
func txStatRig(t *testing.T, proc string) (*klogDev, *clock, *Collector) {
	t.Helper()
	d, ck, c := retryRig(t, "", true)
	// each table unlike the last: the log's added text is found by the
	// end of the text before it (the unit's log has timestamps)
	n := 0
	d.hook = func(cmd string) {
		if cmd == "iwpriv rai0 show stainfo" {
			n++
			d.prints["rai0 stainfo"] = macDump + fmt.Sprintf("<4>rai0 table %d\n", n)
		}
	}
	d.setUp("rai2", true) // fc:3c:d7:31:00:cd's BSS
	writeTxStat(t, d, proc)
	return d, ck, c
}

func writeTxStat(t *testing.T, d *klogDev, proc string) {
	t.Helper()
	p := filepath.Join(d.root, filepath.FromSlash(txStatProc))
	if proc == "" {
		os.Remove(p)
		return
	}
	if err := os.WriteFile(p, []byte(proc), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollectTxStat(t *testing.T) {
	d, ck, c := txStatRig(t, txStatText)
	ctx := context.Background()
	s, err := c.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	na := radioOf(s, "na")
	if na.NoTxCounters {
		t.Fatal("5 GHz with udeco_txstat: NoTxCounters")
	}
	if !radioOf(s, "ng").NoTxCounters {
		t.Error("2.4 GHz without staretry: TX counters reported")
	}
	stas := stationsOf(na)
	if st := stas["fc:3c:d7:31:00:cd"]; st.TxPackets != 990 || st.TxRetries != 110 || st.TxFailed != 0 {
		t.Errorf("fc:3c:d7:31:00:cd = %+v, want 110 retries of 990 packets", st)
	}
	if st := stas["c0:f8:53:17:23:a7"]; st.TxPackets != 50 || st.TxRetries != 0 {
		t.Errorf("c0:f8:53:17:23:a7 = %+v, want 50 packets, no retries (no sample yet)", st)
	}
	if st := stas["96:97:74:02:d6:8b"]; st.TxPackets != 0 || st.TxRetries != 0 {
		t.Errorf("a station without a row got counts: %+v", st)
	}

	// a reading without the station, then a failed read: its counts stand
	writeTxStat(t, d, "udeco_txstat 1 dev=rai0 stations=0 queries=4 failed=0\n")
	c.Invalidate()
	ck.t = ck.t.Add(time.Second)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if st := stationsOf(radioOf(s, "na"))["fc:3c:d7:31:00:cd"]; st.TxPackets != 990 || st.TxRetries != 110 {
		t.Errorf("after a reading without it: %+v", st)
	}
	writeTxStat(t, d, "")
	c.Invalidate()
	ck.t = ck.t.Add(time.Second)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	na = radioOf(s, "na")
	if st := stationsOf(na)["fc:3c:d7:31:00:cd"]; st.TxPackets != 990 || st.TxRetries != 110 || na.NoTxCounters {
		t.Errorf("after a failed read: %+v, NoTxCounters %v", st, na.NoTxCounters)
	}

	// it moves on from its last row
	writeTxStat(t, d, "udeco_txstat 1 dev=rai0 stations=1 queries=6 failed=0\n"+
		"fc:3c:d7:31:00:cd 2 1 50 5 150 15 3 1800\n")
	c.Invalidate()
	ck.t = ck.t.Add(time.Second)
	if s, err = c.Collect(ctx); err != nil {
		t.Fatal(err)
	}
	if st := stationsOf(radioOf(s, "na"))["fc:3c:d7:31:00:cd"]; st.TxPackets != 1935 || st.TxRetries != 215 {
		t.Errorf("after the next row: %+v, want 215 retries of 1935 packets", st)
	}
}

// TestCollectNoTxStat: without the module the 5 GHz radio reports no TX
// counters, and its stations no packets or retries.
func TestCollectNoTxStat(t *testing.T) {
	for name, proc := range map[string]string{"no module": "", "radio down": "udeco_txstat 1 dev=rai0 down\n"} {
		t.Run(name, func(t *testing.T) {
			_, _, c := txStatRig(t, proc)
			s, err := c.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			na := radioOf(s, "na")
			if !na.NoTxCounters {
				t.Error("TX counters reported")
			}
			for _, st := range stationsOf(na) {
				if st.TxPackets != 0 || st.TxRetries != 0 {
					t.Errorf("%s: %+v", st.MAC, st)
				}
			}
		})
	}
}

// TestInformTxStat: a 5 GHz Garage client's retry fields: UniFi's TX
// retries reads 110 / (990 + 110) = 10 %.
func TestInformTxStat(t *testing.T) {
	_, _, c := txStatRig(t, txStatText)
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	f := s.Fields(nil, apstate.CfgInfo{}, nil)
	for _, v := range f["vap_table"].([]map[string]any) {
		if v["radio"] != "na" {
			continue
		}
		for _, st := range v["sta_table"].([]map[string]any) {
			if st["mac"] != "fc:3c:d7:31:00:cd" {
				continue
			}
			if st["tx_retries"] != int64(110) || st["wifi_tx_attempts"] != int64(990+110) || st["wifi_tx_dropped"] != int64(0) {
				t.Errorf("tx_retries %#v wifi_tx_attempts %#v wifi_tx_dropped %#v", st["tx_retries"], st["wifi_tx_attempts"], st["wifi_tx_dropped"])
			}
			return
		}
	}
	t.Fatal("fc:3c:d7:31:00:cd not on a 5 GHz VAP of the inform")
}
