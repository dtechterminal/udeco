// SPDX-License-Identifier: GPL-2.0-or-later

package wl

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

// An idle HT/VHT/HE client's last frame is a 6 Mbps QoS-null: its last data
// rate is reported instead, for as long as it stays associated; a
// legacy-only client's readings are kept as read (the 2026-12-01 "6 Mbps
// upload" on every Deco client).
func TestDataRxRate(t *testing.T) {
	t0 := time.Unix(1000, 0)
	vht := apstate.Station{MAC: "aa", HT: true, VHT: true}

	st := vht
	st.RxRate = 6000 // only a doze frame seen so far: nothing better known
	if got, keep := dataRxRate(st, 0, rxSeen{}, false, t0); got != 6000 || keep.kbps != 0 {
		t.Fatalf("first legacy reading: %d %+v", got, keep)
	}
	st.RxRate = 390000 // a data frame
	got, keep := dataRxRate(st, 0, rxSeen{}, false, t0)
	if got != 390000 || keep.kbps != 390000 {
		t.Fatalf("data reading: %d %+v", got, keep)
	}
	st.RxRate = 6000 // dozing again: the data rate stands, however long
	if got, k := dataRxRate(st, 0, keep, true, t0.Add(time.Minute)); got != 390000 || k != keep {
		t.Errorf("legacy after data: %d %+v", got, k)
	}
	if got, k := dataRxRate(st, 0, keep, true, t0.Add(6*time.Hour)); got != 390000 || k != keep {
		t.Errorf("an hours-old data rate dropped: %d %+v", got, k)
	}
	st.RxRate = 24000 // any legacy rate, not only 6 Mbps
	if got, _ := dataRxRate(st, 0, keep, true, t0.Add(time.Minute)); got != 390000 {
		t.Errorf("24 Mbps legacy frame: %d", got)
	}

	// rx_report's data rate wins over sta_info's last frame, and is kept
	st.RxRate = 6000
	if got, k := dataRxRate(st, 325000, keep, true, t0); got != 325000 || k.kbps != 325000 {
		t.Errorf("rx_report rate: %d %+v", got, k)
	}
	// a legacy rx_report rate (QoS-nulls only) is no data rate either
	if got, _ := dataRxRate(st, 6000, keep, true, t0); got != 390000 {
		t.Errorf("legacy rx_report rate: %d", got)
	}

	g := apstate.Station{MAC: "bb", RxRate: 54000} // 11g-only: 54 Mbps is data
	if got, keep := dataRxRate(g, 0, rxSeen{kbps: 1, at: t0}, true, t0); got != 54000 || keep.kbps != 0 {
		t.Errorf("legacy-only client: %d %+v", got, keep)
	}
	if got, _ := dataRxRate(g, 36000, rxSeen{}, false, t0); got != 36000 {
		t.Errorf("legacy-only client, rx_report: %d", got)
	}
}

// The collector keeps the rate per radio and station, and forgets stations
// that left.
func TestFixRxRatesPrune(t *testing.T) {
	c := &Collector{}
	t0 := time.Unix(1000, 0)
	seen := map[string]bool{}
	sts := []apstate.Station{{MAC: "aa", HE: true, RxRate: 6000}}
	c.fixRxRates("wl1", sts, map[string]int{"aa": 576500}, t0, seen)
	if sts[0].RxRate != 576500 {
		t.Fatalf("rx rate %d, want rx_report's", sts[0].RxRate)
	}
	sts[0].RxRate = 6000
	seen = map[string]bool{}
	c.fixRxRates("wl1", sts, nil, t0.Add(time.Hour), seen)
	if sts[0].RxRate != 576500 {
		t.Fatalf("rx rate %d, want the last data rate", sts[0].RxRate)
	}
	c.pruneRxRates("wl1", map[string]bool{})
	if len(c.rx) != 0 {
		t.Errorf("left station kept: %v", c.rx)
	}
}

// rx_report as Bedroom's X20 prints it (2026-12-02), plus a station whose
// busiest TID is not its first row, and the driver's other answers.
func TestParseRxReport(t *testing.T) {
	out := `   Station Address (rssi), tid,  ampdu,    mpdu, Data Mbps,  PHY Mbps,   bw,  mcs,  Nss,  oow,holes,  dup,rtries, ofdma, tones,   air
D8:EB:46:8A:11:78 (-63dBm),  0,      0,     231,       0.0,     325.0,   80,    7,    1,    0,    0,    0,    0,     0%,     0,    0%
                          ,  7,      0,      84,       0.0,     325.0,   80,    7,    1,    0,    0,    0,    0,     0%,     0,    0%
44:07:0B:7C:5F:51 (-67dBm),  0,      0,      67,       0.0,     292.5,   80,    6,    1,    0,    0,    0,    0,     0%,     0,    0%
                          ,  7,      0,     114,       0.0,     325.0,   80,    7,    1,    0,    0,    0,    1,     0%,     0,    0%
fc:3c:d7:ab:49:bb (-50dBm),  0,      0,       0,       0.0,       0.0,   20,    0,    0,    0,    0,    0,    0,     0%,     0,    0%
`
	want := map[string]int{"d8:eb:46:8a:11:78": 325000, "44:07:0b:7c:5f:51": 325000}
	if got := parseRxReport([]byte(out)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, other := range []string{"No stations are currently associated.\n", "wl: Unsupported\n", "",
		"   Station Address (rssi), tid,  ampdu,    mpdu, Data Mbps,  PHY Mbps,   bw,  mcs,  Nss,  oow,holes,  dup,rtries, ofdma, tones,   air\n"} {
		if got := parseRxReport([]byte(other)); len(got) != 0 {
			t.Errorf("%q: %v", other, got)
		}
	}
}

// Collect reads rx_report on every VAP with stations and reports its data
// rate; a driver without it changes nothing.
func TestCollectRxReport(t *testing.T) {
	c, fr, _ := newTestCollector(t)
	s, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var mac string
	var before int
	for _, r := range s.Radios {
		for _, v := range r.VAPs {
			if v.Iface == "wl12" && len(v.Stations) > 0 {
				mac, before = v.Stations[0].MAC, v.Stations[0].RxRate
			}
		}
	}
	if mac == "" {
		t.Fatal("no station on wl12 in the fixtures")
	}
	fr.set("wl -i wl12 rx_report -comma -noidle", response{out: "   Station Address (rssi), tid,  ampdu,    mpdu, Data Mbps,  PHY Mbps\n" +
		mac + " (-60dBm),  0,      3,     40,       0.0,     866.7\n"})
	s, err = c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Radios {
		for _, v := range r.VAPs {
			for _, st := range v.Stations {
				if v.Iface == "wl12" && st.MAC == mac && st.RxRate != 866700 {
					t.Errorf("%s rx %d, want rx_report's 866700 (sta_info read %d)", mac, st.RxRate, before)
				}
			}
		}
	}
}
