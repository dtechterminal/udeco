// SPDX-License-Identifier: GPL-2.0-or-later

package wl

import (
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
// An HT, VHT or HE station never sends data at a legacy OFDM/CCK rate (its
// lowest data rate is MCS0, 6.5 Mbps and up), so a legacy reading from one
// is not a data frame. Then the last non-legacy reading seen for it within
// rxRateKeep is reported instead; with none (a client that only dozed since
// it joined), the driver's value stands, as before. A legacy-only (11a/b/g)
// station's readings are its data rates and are kept as read.
const rxRateKeep = 10 * time.Minute

// rxSeen is a station's last non-legacy rx reading.
type rxSeen struct {
	kbps int
	at   time.Time
}

// legacyKbps are the 802.11a/b/g rates, in kbit/s as sta_info prints them.
var legacyKbps = map[int]bool{
	1000: true, 2000: true, 5500: true, 11000: true, // CCK
	6000: true, 9000: true, 12000: true, 18000: true, 24000: true, 36000: true, 48000: true, 54000: true, // OFDM
}

// dataRxRate is the rx rate to report for st, given its previous reading
// (ok: there is one); keep is what to remember for next time (zero: forget).
func dataRxRate(st apstate.Station, prev rxSeen, ok bool, now time.Time) (kbps int, keep rxSeen) {
	ht := st.HT || st.VHT || st.HE
	if !ht || st.RxRate <= 0 || !legacyKbps[st.RxRate] {
		if ht && st.RxRate > 0 {
			return st.RxRate, rxSeen{kbps: st.RxRate, at: now}
		}
		return st.RxRate, rxSeen{}
	}
	if ok && prev.kbps > 0 && now.Sub(prev.at) < rxRateKeep {
		return prev.kbps, prev
	}
	return st.RxRate, rxSeen{}
}

// fixRxRates applies dataRxRate to the stations of one VAP (c.mu held) and
// marks each one in seen, so pruneRxRates can drop the stations that left.
func (c *Collector) fixRxRates(radio string, sts []apstate.Station, now time.Time, seen map[string]bool) {
	if c.rx == nil {
		c.rx = map[string]rxSeen{}
	}
	for i := range sts {
		key := radio + "/" + sts[i].MAC
		seen[key] = true
		prev, ok := c.rx[key]
		kbps, keep := dataRxRate(sts[i], prev, ok, now)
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
