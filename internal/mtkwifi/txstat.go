// SPDX-License-Identifier: GPL-2.0-or-later

package mtkwifi

import (
	"net"
	"os"
	"strconv"
	"strings"
)

// The 5 GHz radio's per-station TX attempts and failures, from the
// udeco_txstat kernel module (tools/udeco_txstat; loaded at boot by
// deploy/jio-start.sh txstat5g when installed). The MT7663 is Jio's binary
// in the kernel: no `show` prints these, so without the module the radio
// reports no TX counters (UniFi shows none rather than 0 %).
//
// The firmware clears a station's counts as each query reads them, and the
// driver queries every station once a second, summing only the successes
// (TotalTxSuccessCnt). Each read of the module asks too, so it gets what
// the station sent since the driver's last query: a sample. The module
// prints its sums of those samples and the driver's success total; this
// side turns them into counters from the association:
//
//	packets  += Δdrv_succ + Δ(sum_cnt - sum_fail)
//	failures += Δsum_fail + Δdrv_succ × sum_fail / (sum_cnt - sum_fail)
//
// The samples fall at random points of the driver's one-second cycle, so
// their failure rate stands for the whole; the driver's successes are
// scaled by the association's sampled rate so far (0 until a sample has
// any). Both only grow; a drop (a new association) starts them again.

// txStatProc is the module's file (under CollectorOptions.Root).
const txStatProc = "/proc/udeco_txstat"

// txStatRow is one station line of /proc/udeco_txstat.
type txStatRow struct {
	sumCnt, sumFail, reads, drvSucc int64
}

// parseTxStat parses the module's file for dev:
//
//	udeco_txstat 1 dev=rai0 stations=2 queries=40 failed=0
//	fc:3c:d7:31:00:cd 1 1 12 1 480 31 40 91022
//
// (mac aid wcid last_cnt last_fail sum_cnt sum_fail reads drv_succ). ok is
// false without the header (no module, another version, or the radio absent
// or down: "udeco_txstat 1 dev=rai0 down").
func parseTxStat(b, dev string) (rows map[string]txStatRow, ok bool) {
	lines := strings.Split(b, "\n")
	h := strings.Fields(lines[0])
	if len(h) < 4 || h[0] != "udeco_txstat" || h[1] != "1" || h[2] != "dev="+dev || !strings.HasPrefix(h[3], "stations=") {
		return nil, false
	}
	rows = map[string]txStatRow{}
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 9 {
			continue
		}
		mac, err := net.ParseMAC(f[0])
		if err != nil || len(mac) != 6 {
			continue
		}
		var v [4]int64
		bad := false
		for i, s := range []string{f[5], f[6], f[7], f[8]} {
			if v[i], err = strconv.ParseInt(s, 10, 64); err != nil || v[i] < 0 {
				bad = true
			}
		}
		if bad || v[1] > v[0] {
			continue
		}
		rows[mac.String()] = txStatRow{sumCnt: v[0], sumFail: v[1], reads: v[2], drvSucc: v[3]}
	}
	return rows, true
}

// txStatRadio is a radio's state: whether the module has answered (it is
// loaded once a boot and never unloaded by udeco, so a failed read after
// that keeps the last counters instead of turning the counters off), and
// its stations' counters.
type txStatRadio struct {
	has bool
	sta map[string]*txStatSta
}

// txStatSta is a station's counters from the association (pk, fail as
// floats: the scaled failures are fractional) and the row they were last
// moved by.
type txStatSta struct {
	last     txStatRow
	pk, fail float64
}

// u32Wrap: the driver's TotalTxSuccessCnt is a u32. A drop from the upper
// half to the lower is a wrap (4 G packets: weeks of a busy station); any
// other drop is a new association.
const u32Wrap = 1 << 32

// advance moves s by r; false: r is a new association (s is to start again).
func (s *txStatSta) advance(r txStatRow) bool {
	dC, dF, dR := r.sumCnt-s.last.sumCnt, r.sumFail-s.last.sumFail, r.reads-s.last.reads
	dS := r.drvSucc - s.last.drvSucc
	if dS < 0 && s.last.drvSucc >= u32Wrap/2 && r.drvSucc < u32Wrap/2 {
		dS += u32Wrap
	}
	if dC < 0 || dF < 0 || dR < 0 || dS < 0 || dF > dC {
		return false
	}
	s.pk += float64(dS + dC - dF)
	s.fail += float64(dF) + float64(dS)*r.rate()
	s.last = r
	return true
}

// rate is the association's sampled failures per success (0 without one).
func (r txStatRow) rate() float64 {
	if ok := r.sumCnt - r.sumFail; ok > 0 {
		return float64(r.sumFail) / float64(ok)
	}
	return 0
}

// newTxStatSta starts a station's counters at what r holds: its
// association so far.
func newTxStatSta(r txStatRow) *txStatSta {
	return &txStatSta{last: r, pk: float64(r.drvSucc + r.sumCnt - r.sumFail),
		fail: float64(r.sumFail) + float64(r.drvSucc)*r.rate()}
}

// txStats reads the module for the radio main and sets its stations'
// TxPackets (successful MPDUs) and TxRetries (failed attempts; as with the
// MT7603's staretry, a retried attempt and a final drop are not told apart,
// so TxFailed stays 0). A station missing from a reading keeps its last
// counters, as does every station when a read fails. c.mu is held, and the
// driver may be read (reading): each read asks the firmware.
func (c *Collector) txStats(main string, stas []sta) {
	rad := c.txstat[main]
	if rad == nil {
		rad = &txStatRadio{sta: map[string]*txStatSta{}}
		c.txstat[main] = rad
	}
	var rows map[string]txStatRow
	if b, err := os.ReadFile(c.path(txStatProc)); err == nil {
		var ok bool
		if rows, ok = parseTxStat(string(b), main); ok {
			rad.has = true
		}
	}
	if !rad.has {
		return
	}
	next := map[string]*txStatSta{}
	for i := range stas {
		mac := stas[i].MAC
		s := rad.sta[mac]
		if r, ok := rows[mac]; ok {
			if s == nil || !s.advance(r) {
				s = newTxStatSta(r)
			}
		}
		if s == nil {
			continue
		}
		next[mac] = s
		stas[i].TxPackets, stas[i].TxRetries = int64(s.pk), int64(s.fail)
	}
	rad.sta = next
}

// txStatKnown: the module has given the radio's counts.
func (c *Collector) txStatKnown(main string) bool {
	r := c.txstat[main]
	return r != nil && r.has
}
