// SPDX-License-Identifier: GPL-2.0-or-later

package wl

import (
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

// An idle HT/VHT/HE client's last frame is a 6 Mbps QoS-null: its last data
// rate is reported instead, for rxRateKeep; a legacy-only client's readings
// are kept as read (the 2026-12-01 "6 Mbps upload" on every Deco client).
func TestDataRxRate(t *testing.T) {
	t0 := time.Unix(1000, 0)
	vht := apstate.Station{MAC: "aa", HT: true, VHT: true}

	st := vht
	st.RxRate = 6000 // only a doze frame seen so far: nothing better known
	if got, keep := dataRxRate(st, rxSeen{}, false, t0); got != 6000 || keep.kbps != 0 {
		t.Fatalf("first legacy reading: %d %+v", got, keep)
	}
	st.RxRate = 390000 // a data frame
	got, keep := dataRxRate(st, rxSeen{}, false, t0)
	if got != 390000 || keep.kbps != 390000 {
		t.Fatalf("data reading: %d %+v", got, keep)
	}
	st.RxRate = 6000 // dozing again: the data rate stands
	if got, k := dataRxRate(st, keep, true, t0.Add(time.Minute)); got != 390000 || k != keep {
		t.Errorf("legacy after data: %d %+v", got, k)
	}
	if got, k := dataRxRate(st, keep, true, t0.Add(rxRateKeep)); got != 6000 || k.kbps != 0 {
		t.Errorf("stale data rate kept: %d %+v", got, k)
	}
	st.RxRate = 24000 // any legacy rate, not only 6 Mbps
	if got, _ := dataRxRate(st, keep, true, t0.Add(time.Minute)); got != 390000 {
		t.Errorf("24 Mbps legacy frame: %d", got)
	}

	g := apstate.Station{MAC: "bb", RxRate: 54000} // 11g-only: 54 Mbps is data
	if got, keep := dataRxRate(g, rxSeen{kbps: 1, at: t0}, true, t0); got != 54000 || keep.kbps != 0 {
		t.Errorf("legacy-only client: %d %+v", got, keep)
	}
}

// The collector keeps the rate per radio and station, and forgets stations
// that left.
func TestFixRxRatesPrune(t *testing.T) {
	c := &Collector{}
	t0 := time.Unix(1000, 0)
	seen := map[string]bool{}
	sts := []apstate.Station{{MAC: "aa", HE: true, RxRate: 576000}}
	c.fixRxRates("wl1", sts, t0, seen)
	sts[0].RxRate = 6000
	seen = map[string]bool{}
	c.fixRxRates("wl1", sts, t0.Add(time.Second), seen)
	if sts[0].RxRate != 576000 {
		t.Fatalf("rx rate %d, want the last data rate", sts[0].RxRate)
	}
	c.pruneRxRates("wl1", map[string]bool{})
	if len(c.rx) != 0 {
		t.Errorf("left station kept: %v", c.rx)
	}
}
