// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/translate"
	"github.com/dtechterminal/udeco/internal/wl"
)

// offCol is a collector that listens off-channel: home channels 1 and 157,
// and a network on 2.4 GHz channel 6 and on 5 GHz channels 36 and 40.
type offCol struct {
	collector
	calls []string
	t     time.Time
}

func (c *offCol) Caps(context.Context) (wl.Caps, error) {
	return wl.Caps{Country: "IN", Bands: map[string]wl.BandCaps{
		"ng": {Channels: map[int][]int{20: {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}}},
		"na": {Channels: map[int][]int{20: {36, 40, 44, 48, 52, 149, 153, 157, 161}, 80: {36, 149}}},
	}}, nil
}

func (c *offCol) HomeChannel(_ context.Context, band string) (int, error) {
	if band == "ng" {
		return 1, nil
	}
	return 157, nil
}

var offNets = map[int]apstate.BSS{
	6:  {BSSID: "00:00:00:00:00:06", SSID: "six", Freq: 2437, Channel: 6, Signal: -70},
	36: {BSSID: "00:00:00:00:00:36", SSID: "thirtysix", Freq: 5180, Channel: 36, Signal: -80},
	40: {BSSID: "00:00:00:00:00:40", SSID: "forty", Freq: 5200, Channel: 40, Signal: -85},
}

func (c *offCol) OffScan(_ context.Context, band string, ch int) (*apstate.ScanResult, error) {
	c.calls = append(c.calls, fmt.Sprintf("%s/%d", band, ch))
	res := &apstate.ScanResult{Band: band, Time: c.t}
	if b, ok := offNets[ch]; ok {
		res.BSS = append(res.BSS, b)
	}
	return res, nil
}

func offAgent(c *offCol) *agent {
	a := &agent{scans: newScanner(), offs: newOffScan(), cfg: &Config{}, wake: make(chan struct{}, 1)}
	a.o.col = c
	a.o.now = func() time.Time { return c.t }
	a.o.logf = func(string, ...any) {}
	a.takeover.Store(true)
	return a
}

// Each step has both radios listen on one channel; the home channel and
// channels the radio does not allow are never asked; once a channel had a
// network it is revisited every other step, and the full rotation still
// reaches every channel.
func TestOffScanRotation(t *testing.T) {
	c := &offCol{t: time.Unix(1_000_000, 0)}
	a := offAgent(c)
	for range 24 {
		if did := a.offScanStep(context.Background()); len(did) != 2 {
			t.Fatalf("step listened on %v, want both bands", did)
		}
		c.t = c.t.Add(3 * time.Minute)
	}
	count := map[string]int{}
	for _, k := range c.calls {
		count[k]++
	}
	for _, home := range []string{"ng/1", "na/157"} {
		if count[home] > 0 {
			t.Errorf("listened on the home channel %s", home)
		}
	}
	for _, ch := range []string{"na/36", "na/40", "na/44", "na/48", "na/52", "na/149", "na/153", "na/161", "ng/2", "ng/11"} {
		if count[ch] == 0 {
			t.Errorf("%s never listened on in 24 steps: %v", ch, count)
		}
	}
	// the occupied 5 GHz channels (36, 40) come round far more often than
	// an empty one
	if count["na/36"] < 3*count["na/44"] || count["ng/6"] < 3*count["ng/2"] {
		t.Errorf("occupied channels not favoured: %v", count)
	}
	// a listen that heard a network asks for an inform at once
	select {
	case <-a.wake:
	default:
		t.Error("no inform asked for after a listen that heard networks")
	}
	// and the neighbours are in scan_table, kept as off-channel rows
	r := a.scans.results["na"]
	var got []string
	for _, b := range r.BSS {
		got = append(got, b.SSID)
		if b.Keep != offScanKeep {
			t.Errorf("%s kept %s, want %s", b.SSID, b.Keep, offScanKeep)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"forty", "thirtysix"}) {
		t.Errorf("5 GHz scan_table %v", got)
	}
}

// A band whose clients move data waits; an idle band still listens. A
// controller scan, a Wi-Fi apply, a memory shortage and observe mode stop
// every listen.
func TestOffScanSkips(t *testing.T) {
	c := &offCol{t: time.Unix(1_000_000, 0)}
	a := offAgent(c)
	snap := func(rx int64) *apstate.Snapshot {
		return &apstate.Snapshot{Radios: []apstate.Radio{
			{Band: "na", VAPs: []apstate.Radio{{Stations: []apstate.Station{{MAC: "aa", RxBytes: rx}}}}},
			{Band: "ng", VAPs: []apstate.Radio{{Stations: []apstate.Station{{MAC: "bb", RxBytes: 10}}}}},
		}}
	}
	a.offs.noteTraffic(snap(1000))
	a.offs.noteTraffic(snap(1000 + 5<<20)) // 5 MB on 5 GHz since the last reading
	if did := a.offScanStep(context.Background()); !slices.Equal(did, []string{"ng"}) {
		t.Errorf("busy 5 GHz: listened on %v, want ng only", did)
	}
	a.offs.noteTraffic(snap(1000 + 5<<20 + 100)) // idle again
	if did := a.offScanStep(context.Background()); len(did) != 2 {
		t.Errorf("idle: listened on %v", did)
	}

	for name, set := range map[string]func(bool){
		"wifi apply": func(on bool) { a.wifiBusy.Store(on) },
		"shed":       func(on bool) { a.shed.Store(on) },
		"observe":    func(on bool) { a.takeover.Store(!on) },
		"controller scan": func(on bool) {
			if on {
				a.scans.begin("spectrum-scan", false, true)
			} else {
				a.scans.end()
			}
		},
	} {
		n := len(c.calls)
		set(true)
		a.offScanStep(context.Background())
		set(false)
		if len(c.calls) != n {
			t.Errorf("%s: listened: %v", name, c.calls[n:])
		}
	}
}

// What a listen heard outlives the own-channel listen's keepSeen and goes
// after offScanKeep; the own-channel rows keep their keepSeen.
func TestOffScanKeep(t *testing.T) {
	t0 := time.Unix(2_000_000, 0)
	sc := newScanner()
	sc.addOff("na", apstate.ScanResult{Band: "na", Time: t0, BSS: []apstate.BSS{offNets[36]}})
	sc.addBSS("na", apstate.ScanResult{Band: "na", Time: t0, BSS: []apstate.BSS{{BSSID: "00:00:00:00:01:57", Channel: 157, Freq: 5785}}})
	at := func(d time.Duration) []string {
		sc.addBSS("na", apstate.ScanResult{Band: "na", Time: t0.Add(d)}) // own-channel listens hear nothing
		var out []string
		for _, b := range sc.results["na"].BSS {
			out = append(out, b.BSSID)
		}
		slices.Sort(out)
		return out
	}
	if got := at(keepSeen + time.Minute); !slices.Equal(got, []string{offNets[36].BSSID}) {
		t.Errorf("after keepSeen: %v, want the off-channel row only", got)
	}
	if got := at(offScanKeep + time.Minute); len(got) != 0 {
		t.Errorf("after offScanKeep: %v", got)
	}
}

// The controller's 11k-scan time runs one full rotation of both bands,
// once a day, within the hour after it; none without the cron job.
func TestOffScanNightly(t *testing.T) {
	defer func(g time.Duration) { offNightGap = g }(offNightGap)
	offNightGap = time.Millisecond
	loc := time.FixedZone("IST", 5*3600+1800)
	c := &offCol{t: time.Date(2026, 12, 3, 3, 59, 0, 0, loc)}
	a := offAgent(c)
	ctx := context.Background()
	a.offScanNightly(ctx)
	if len(c.calls) != 0 {
		t.Fatalf("no 11k-scan job, yet listened: %v", c.calls)
	}
	a.offs.setElevenK(&translate.DailyTime{Hour: 4})
	a.offScanNightly(ctx) // 03:59: not yet
	if len(c.calls) != 0 {
		t.Fatalf("before 04:00: %v", c.calls)
	}
	c.t = c.t.Add(2 * time.Minute) // 04:01
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { a.offScanNightly(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the nightly rotation did not finish")
	}
	// 10 channels on 2.4 GHz and 8 on 5 GHz besides the home ones
	if len(c.calls) != 18 {
		t.Errorf("nightly rotation: %d listens %v, want 18", len(c.calls), c.calls)
	}
	n := len(c.calls)
	a.offScanNightly(ctx) // the same night again: done already
	if len(c.calls) != n {
		t.Errorf("ran twice in one night")
	}
}

func TestOffChannels(t *testing.T) {
	if got := offChannels([]int{149, 36, 157, 36, 0, 40}, 157); !slices.Equal(got, []int{36, 40, 149}) {
		t.Errorf("got %v", got)
	}
}

func TestOffScanConfig(t *testing.T) {
	for _, ok := range []int{0, 60, 180, 3600} {
		if err := offScanKey.check(ok); err != nil {
			t.Errorf("%d: %v", ok, err)
		}
	}
	for _, bad := range []int{1, 59, 3601} {
		if err := offScanKey.check(bad); err == nil {
			t.Errorf("%d taken", bad)
		}
	}
	if offScanKey.of(0) != 3*time.Minute {
		t.Errorf("default %s", offScanKey.of(0))
	}
}
