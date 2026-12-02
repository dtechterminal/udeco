// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
	"github.com/dtechterminal/udeco/internal/rf"
	"github.com/dtechterminal/udeco/internal/translate"
)

// The background neighbour scan: parity with a UniFi AP's neighbour list
// (the Network app's AirView "Broadcasts", stat/rogueap).
//
// A real AP's scan_table holds the networks of every channel, not only its
// own: it leaves its channel now and then (the 802.11k scanner,
// `syswrapper.sh 11k-scan`, which the controller sends as a nightly cron
// job, and the background scans of its RF manager). The Deco listened on
// its own channel only (homelisten.go), so on 5 GHz, where most of its
// neighbours are elsewhere, it reported nearly none: Bedroom on 157 heard
// nobody, and the Broadcasts chart showed one network of the 75 the
// controller had seen that day (2026-12-02).
//
// What the controller does with scan_table (Network 11.1, the UCG,
// 2026-12-02):
//   - it takes a row only while its age is under 30 s (live rows never
//     showed an age over 29, though the agent sends rows up to keepSeen
//     old);
//   - a row it took is listed live in stat/rogueap, with the inform's keys
//     (radio among them), for about an hour after the report that carried
//     it (live rows 5 s to 4084 s after their report seen at once);
//   - it is also upserted into the rogue table, which keeps no `radio`.
//     The Broadcasts page filters its band on `radio`, so a stored row is
//     never shown under a band filter (69 of 92 5 GHz rows dropped that
//     way): only a neighbour heard and reported within the hour is on the
//     chart.
//
// So every neighbour must be heard again within the hour. Every
// offScanKey (offscan_s, default 180 s) each radio listens passively on one
// channel other than its own (wl.OffScan, 110 ms), the two radios at once
// (each radio's clients see one 110 ms absence per step). The channel
// alternates between the band's occupied channels (where a network was
// heard within offOccupied), so the neighbours seen come round again in
// about 25 min, and the band's full rotation (every channel the radio
// allows), which finds new ones (5 GHz: about 24 channels, a full round in
// about 2.5 h). The controller's nightly 11k-scan cron job runs a full
// rotation of both bands at its time, as a real AP's 11k scanner does.
// What was heard stays in scan_table offScanKeep (the 802.11k neighbour
// list and the auto channel read it; the controller ignores it once 30 s
// old).
//
// What it costs: the radio is off its channel for about 110 ms each time;
// a client pinged every 50 ms saw one reply delayed to 100-500 ms, nothing
// lost (Bedroom, 2026-12-02). A band's listen is put off while its clients
// move data (offScanBusyRate since the last collection), and every listen
// while a controller scan, a Wi-Fi apply or a scan hold runs, and in
// observe mode. A DFS channel is only ever listened on: the radio never
// transmits there.

// offScanKey: offscan_s, the seconds between two steps (each radio listens
// on one channel per step); 0 in the config = the default.
var offScanKey = secondsKey{name: "offscan_s", min: 60, max: 3600, def: 180}

// offScanKeep: a network heard off-channel stays in scan_table this long.
const offScanKeep = 55 * time.Minute

// offOccupied: a channel where a network was heard within this is
// revisited every other step.
const offOccupied = 3 * time.Hour

// offNightGap: the nightly rotation's pause between two listens, back on
// the radio's channel (a test shortens it).
var offNightGap = time.Second

// offScanTimeout bounds one off-channel listen (110 ms plus results).
const offScanTimeout = 5 * time.Second

// offScanBusyRate: a band whose clients moved more than this (bytes a
// second, both ways, unicast) between the last two collections is busy:
// its listen waits. 64 KiB/s is about 0.5 Mbit/s: a call or a stream, not
// an idle phone's pushes and keep-alives (Bedroom's four idle clients:
// about 7 KiB/s on each band, 2026-12-02).
const offScanBusyRate = 64 << 10

// offScanner is a collector that can listen off-channel (wl, Broadcom).
// The MediaTek collector has no such listen: its driver's own survey
// covers what it covers.
type offScanner interface {
	OffScan(ctx context.Context, band string, channel int) (*apstate.ScanResult, error)
	HomeChannel(ctx context.Context, band string) (int, error)
}

// offScan is the rotation's state (mu: the step runs on its own
// goroutine, traffic is noted from the inform loop, elevenK from the
// worker).
type offScan struct {
	mu       sync.Mutex
	full     map[string]int               // band -> next index in the full rotation
	occ      map[string]int               // band -> next index among the occupied channels
	step     map[string]int               // band -> steps taken (even: occupied, odd: full)
	heard    map[string]map[int]time.Time // band -> channel -> last network heard there
	traffic  map[string]int64             // band -> bytes/s its clients moved since the collection before
	last     map[string]int64             // band -> client byte total of the collection before
	failed   map[string]string            // band -> the last error logged
	skip     map[string]string            // band -> why its listens are put off ("" = they run)
	readAt   time.Time                    // when the last collection was noted
	nightly  time.Time                    // the last nightly full rotation
	elevenK  *translate.DailyTime         // the controller's 11k-scan time (nil: none)
	disabled bool                         // a test's agent: no goroutine
}

func newOffScan() *offScan {
	return &offScan{full: map[string]int{}, occ: map[string]int{}, step: map[string]int{},
		heard: map[string]map[int]time.Time{}, traffic: map[string]int64{}, last: map[string]int64{}, failed: map[string]string{}, skip: map[string]string{}}
}

// noteTraffic records how much each band's clients moved since the
// collection before (inform loop).
func (o *offScan) noteTraffic(s *apstate.Snapshot) {
	if o == nil || s == nil {
		return
	}
	tot := map[string]int64{}
	for _, r := range s.Radios {
		for _, v := range r.VAPs {
			for _, st := range v.Stations {
				tot[r.Band] += st.RxBytes + st.TxBytes
			}
		}
	}
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()
	secs := now.Sub(o.readAt).Seconds()
	o.readAt = now
	if secs < 1 {
		secs = 1
	}
	for band, t := range tot {
		if prev, ok := o.last[band]; ok && t >= prev {
			o.traffic[band] = int64(float64(t-prev) / secs)
		} else {
			o.traffic[band] = 0 // a client left, or the first reading
		}
		o.last[band] = t
	}
	for band := range o.last {
		if _, ok := tot[band]; !ok {
			delete(o.last, band)
			o.traffic[band] = 0
		}
	}
}

// busy reports whether band's clients moved data in the last collection.
func (o *offScan) busy(band string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.traffic[band] > offScanBusyRate
}

// setElevenK records the 11k-scan time of a system_cfg (nil: none).
func (o *offScan) setElevenK(t *translate.DailyTime) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.elevenK = t
}

// pick is the band's next channel among chans (the rotation, home left
// out): every other step an occupied channel when there is one, else the
// next of the full rotation. full forces the full rotation.
func (o *offScan) pick(band string, chans []int, now time.Time, full bool) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	var occ []int
	for _, ch := range chans {
		if t, ok := o.heard[band][ch]; ok && now.Sub(t) < offOccupied {
			occ = append(occ, ch)
		}
	}
	n := o.step[band]
	o.step[band] = n + 1
	if !full && n%2 == 0 && len(occ) > 0 {
		i := o.occ[band] % len(occ)
		o.occ[band] = i + 1
		return occ[i]
	}
	i := o.full[band] % len(chans)
	o.full[band] = i + 1
	return chans[i]
}

// noteHeard records the channels a listen heard networks on.
func (o *offScan) noteHeard(band string, res apstate.ScanResult) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.heard[band] == nil {
		o.heard[band] = map[int]time.Time{}
	}
	for _, b := range res.BSS {
		if b.Channel > 0 {
			o.heard[band][b.Channel] = res.Time
		}
	}
}

// offChannels is the band's rotation: the channels the radio allows (20
// MHz primaries), without its own.
func offChannels(chans []int, home int) []int {
	out := make([]int, 0, len(chans))
	for _, ch := range chans {
		if ch != home && ch > 0 {
			out = append(out, ch)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// startOffScan runs the background neighbour scan when the collector can
// listen off-channel.
func (a *agent) startOffScan(ctx context.Context) {
	if _, ok := a.o.col.(offScanner); !ok || a.offs == nil || a.offs.disabled {
		return
	}
	every := offScanKey.of(a.cfg.OffScanS)
	a.logf("neighbour scan: each radio listens on one other channel every %s (offscan_s), occupied channels every other time; the controller's 11k-scan job runs a full rotation", every)
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		n := time.NewTicker(time.Minute)
		defer n.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				a.offScanStep(ctx)
			case <-n.C:
				a.offScanNightly(ctx)
			}
		}
	}()
}

// offScanStep has each band listen on its next channel; it returns the
// bands that did.
func (a *agent) offScanStep(ctx context.Context) []string {
	var did []string
	for _, band := range rf.Bands() {
		if a.offScanBand(ctx, band, false) {
			did = append(did, band)
		}
	}
	return did
}

// offScanBand listens on band's next channel. full (the nightly rotation)
// takes the full rotation and skips the traffic check.
func (a *agent) offScanBand(ctx context.Context, band string, full bool) bool {
	os, ok := a.o.col.(offScanner)
	why := ""
	switch {
	case !ok:
		why = "the collector has no off-channel listen"
	case a.scanBlock() != "":
		why = a.scanBlock()
	case a.scans.busy():
		why = "a controller scan runs"
	case a.shed.Load():
		why = "memory is short"
	case !full && a.offs.busy(band):
		why = "its clients are moving data"
	}
	if why != "" {
		a.offScanSkip(band, why)
		return false
	}
	chans, ok := a.offChannelsOf(ctx, os, band)
	if !ok {
		a.offScanSkip(band, "no channel to listen on (caps or home channel unread)")
		return false
	}
	a.offScanSkip(band, "")
	ch := a.offs.pick(band, chans, a.o.now(), full)
	bctx, cancel := context.WithTimeout(ctx, offScanTimeout)
	defer cancel()
	res, err := os.OffScan(bctx, band, ch)
	if err != nil {
		a.offScanErr(band, err)
		return false
	}
	a.offScanErr(band, nil)
	a.offs.noteHeard(band, *res)
	a.scans.addOff(band, *res)
	if len(res.BSS) > 0 && a.wake != nil {
		// the controller takes a scan_table row only while it is under
		// 30 s old, and informs come about every 30 s: inform now, as a
		// real AP's scan ends with `mca-cli-op inform` (ath_scan). Without
		// it most rows heard off-channel were never taken (Bedroom: one
		// live 5 GHz row after six steps, 2026-12-02)
		a.wakeLoop()
	}
	return true
}

// offScanSkip logs why band's listens are put off, once per reason, and
// once when they run again (why "").
func (a *agent) offScanSkip(band, why string) {
	a.offs.mu.Lock()
	prev, seen := a.offs.skip[band]
	a.offs.skip[band] = why
	a.offs.mu.Unlock()
	switch {
	case why != "" && why != prev:
		a.logf("neighbour scan %s: put off: %s", band, why)
	case why == "" && (!seen || prev != ""):
		a.logf("neighbour scan %s: listening off-channel", band)
	}
}

// offChannelsOf is band's rotation now (its home channel left out).
func (a *agent) offChannelsOf(ctx context.Context, os offScanner, band string) ([]int, bool) {
	caps, err := a.o.col.Caps(ctx)
	if err != nil {
		return nil, false
	}
	bc, ok := caps.Bands[band]
	if !ok {
		return nil, false
	}
	bctx, cancel := context.WithTimeout(ctx, offScanTimeout)
	home, err := os.HomeChannel(bctx, band)
	cancel()
	if err != nil {
		a.offScanErr(band, err)
		return nil, false
	}
	chans := offChannels(bc.Channels[20], home)
	return chans, len(chans) > 0
}

// offScanErr logs a band's listen error once until it changes.
func (a *agent) offScanErr(band string, err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	a.offs.mu.Lock()
	same := a.offs.failed[band] == msg
	a.offs.failed[band] = msg
	a.offs.mu.Unlock()
	if err != nil && !same {
		a.logf("neighbour scan %s: %v (further identical errors not logged)", band, err)
	}
}

// offScanNightly runs a whole rotation of both bands once a day, within
// the hour after the controller's 11k-scan time (its cron job), as a real
// AP's 11k scanner does then.
func (a *agent) offScanNightly(ctx context.Context) {
	a.offs.mu.Lock()
	at := a.offs.elevenK
	last := a.offs.nightly
	a.offs.mu.Unlock()
	if at == nil {
		return
	}
	now := a.o.now()
	due := time.Date(now.Year(), now.Month(), now.Day(), at.Hour, at.Minute, 0, 0, now.Location())
	if now.Before(due) || now.Sub(due) > time.Hour || !last.Before(due) {
		return
	}
	os, ok := a.o.col.(offScanner)
	if !ok || a.scanBlock() != "" || a.scans.busy() {
		return // tried again next minute, within the hour
	}
	a.offs.mu.Lock()
	a.offs.nightly = now
	a.offs.mu.Unlock()
	n := 0
	for _, band := range rf.Bands() {
		chans, ok := a.offChannelsOf(ctx, os, band)
		if !ok {
			continue
		}
		for range chans {
			if ctx.Err() != nil {
				return
			}
			if a.offScanBand(ctx, band, true) {
				n++
			}
			// the radio goes back to its channel between two listens, as
			// in the daytime step: its clients get a beacon interval
			if err := sleepCtx(ctx, offNightGap); err != nil {
				return
			}
		}
	}
	a.logf("neighbour scan: the controller's 11k-scan (%02d:%02d): %d channel(s) listened on", at.Hour, at.Minute, n)
}

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
