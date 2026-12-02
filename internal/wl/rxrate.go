// SPDX-License-Identifier: GPL-2.0-or-later

package wl

import (
	"strconv"
	"strings"
	"time"

	"github.com/dtechterminal/udeco/internal/apstate"
)

// The client's receive rate (the controller's rx_rate, "uplink" in the
// Network app).
//
// `wl sta_info` gives only "rate of last rx pkt": the rate of whatever frame
// the station sent last, and its "rx nrate" says no more ("legacy rate 6
// Mbps"). A phone or laptop that is idle, or dozing between bursts, last sent
// a QoS-null or management frame, and those go at a basic rate: 6 Mbps on
// 5 GHz. So nearly every client showed 6 Mbps uplink in UniFi whatever its
// link (seen on all three X20s, 2026-12-01: a tenant's laptop moving 55
// Mbps through Hallway showed 6 Mbps), and the owner read it as a slow
// upload.
//
// Two sources fix it:
//
//   - `wl -i <vap> rx_report -comma -noidle` (readRxReport): per station and
//     TID, the MPDUs received since the last call and their PHY rate (MCS,
//     Nss, width), cleared on read. Read at every collection, it catches the
//     data frames an idle client sends now and then (keep-alives, pushes),
//     which "last rx pkt" almost never shows: an idle Galaxy Tab on Hallway
//     read 6 Mbps for 8 minutes after a reboot on sta_info alone
//     (2026-12-02), while rx_report gave Bedroom's clients' 325 Mbps (VHT
//     MCS 7 Nss 1 80 MHz) every 5 s.
//   - sta_info's own reading, when it is a data rate.
//
// An HT, VHT or HE station never sends data at a legacy OFDM/CCK rate (its
// lowest data rate is MCS0, 6.5 Mbps and up), so a legacy reading from one,
// from either source, is not a data frame (a QoS-null has a TID too). The
// last data rate seen is kept for the whole association, as a UniFi AP
// shows the rate of the last data frame however long ago it came; the
// driver's value stands only until the first data frame is seen. A
// legacy-only (11a/b/g) station's readings are its data rates and are kept
// as read.

// rxSeen is a station's last data rx reading.
type rxSeen struct {
	kbps int
	at   time.Time
}

// legacyKbps are the 802.11a/b/g rates, in kbit/s as sta_info prints them.
var legacyKbps = map[int]bool{
	1000: true, 2000: true, 5500: true, 11000: true, // CCK
	6000: true, 9000: true, 12000: true, 18000: true, 24000: true, 36000: true, 48000: true, 54000: true, // OFDM
}

// dataRxRate is the rx rate to report for st, given rx_report's data rate
// since the last collection (rep, 0: none) and its previous data reading
// (ok: there is one); keep is what to remember for next time (zero: forget).
func dataRxRate(st apstate.Station, rep int, prev rxSeen, ok bool, now time.Time) (kbps int, keep rxSeen) {
	ht := st.HT || st.VHT || st.HE
	if !ht {
		if rep > 0 {
			return rep, rxSeen{}
		}
		return st.RxRate, rxSeen{}
	}
	if rep > 0 && !legacyKbps[rep] {
		return rep, rxSeen{kbps: rep, at: now}
	}
	if st.RxRate > 0 && !legacyKbps[st.RxRate] {
		return st.RxRate, rxSeen{kbps: st.RxRate, at: now}
	}
	if ok && prev.kbps > 0 {
		return prev.kbps, prev
	}
	return st.RxRate, rxSeen{}
}

// fixRxRates applies dataRxRate to the stations of one VAP (c.mu held),
// with rep the VAP's rx_report rates (nil: none), and marks each one in
// seen, so pruneRxRates can drop the stations that left.
func (c *Collector) fixRxRates(radio string, sts []apstate.Station, rep map[string]int, now time.Time, seen map[string]bool) {
	if c.rx == nil {
		c.rx = map[string]rxSeen{}
	}
	for i := range sts {
		key := radio + "/" + sts[i].MAC
		seen[key] = true
		prev, ok := c.rx[key]
		kbps, keep := dataRxRate(sts[i], rep[sts[i].MAC], prev, ok, now)
		sts[i].RxRate = kbps
		if keep.kbps > 0 {
			c.rx[key] = keep
		} else {
			delete(c.rx, key)
		}
	}
}

// pruneRxRates forgets the stations of radio that are no longer associated.
func (c *Collector) pruneRxRates(radio string, seen map[string]bool) {
	pre := radio + "/"
	for k := range c.rx {
		if len(k) > len(pre) && k[:len(pre)] == pre && !seen[k] {
			delete(c.rx, k)
		}
	}
}

// parseRxReport reads `wl -i <vap> rx_report -comma -noidle`:
//
//	   Station Address (rssi), tid,  ampdu,    mpdu, Data Mbps,  PHY Mbps,   bw,  mcs,  Nss, ...
//	D8:EB:46:8A:11:78 (-63dBm),  0,      0,     231,       0.0,     325.0,   80,    7,    1, ...
//	                          ,  7,      0,      84,       0.0,     325.0,   80,    7,    1, ...
//
// A station's first row names it, its other TIDs follow with the address
// blank. For each station it gives the PHY rate (kbit/s) of the TID that
// received the most MPDUs since the last call; a station with none is left
// out. Anything else ("No stations are currently associated.", a driver
// without the command) gives an empty map.
func parseRxReport(out []byte) map[string]int {
	res := map[string]int{}
	cur, best := "", 0
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, ",")
		if len(f) < 6 {
			continue
		}
		addr := strings.TrimSpace(f[0])
		if addr != "" {
			cur, best = "", 0
			if i := strings.IndexByte(addr, ' '); i > 0 {
				addr = addr[:i]
			}
			mac, err := NormMAC(addr)
			if err != nil {
				continue // the header
			}
			cur = mac
		}
		if cur == "" {
			continue
		}
		mpdu, err1 := strconv.Atoi(strings.TrimSpace(f[3]))
		phy, err2 := strconv.ParseFloat(strings.TrimSpace(f[5]), 64)
		if err1 != nil || err2 != nil || mpdu <= best || phy <= 0 {
			continue
		}
		best = mpdu
		res[cur] = int(phy*1000 + 0.5)
	}
	return res
}
