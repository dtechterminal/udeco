// SPDX-License-Identifier: GPL-2.0-or-later

package apstate

import (
	"encoding/binary"
	"net"
	"time"
)

// Snapshot is one reading of the AP.
type Snapshot struct {
	Time     time.Time
	Model    string
	Hostname string
	Release  string
	Uptime   int64
	Load     [3]float64
	CPUTotal int64 // /proc/stat jiffies, all states
	CPUIdle  int64 // idle + iowait
	MemTotal int64
	MemFree  int64
	MemBuf   int64
	MemCache int64
	MAC      string // br-lan MAC (the AP's identity)
	IP       string // br-lan's IPv4: the first that is not link-local
	Netmask  string
	// IPv4s: every IPv4 address on br-lan (CIDR), in the kernel's order
	// (nil: the collector does not list them; IP is all there is)
	IPv4s   []string `json:",omitempty"`
	Gateway string
	Radios  []Radio
	Ports   []Port
	ARP     map[string]string // mac -> ip
	FDB     []FDBEntry        // br-lan forwarding database
	LLDP    []LLDPNeighbor    // what lldpd hears on the ports (empty without lldpd)
	// UplinkName: the port that is always the uplink (-uplink-port, not
	// read from the AP); empty = found from the gateway's FDB entry.
	UplinkName string
	// RearUplink: the port number the model gives its rear uplink jack
	// (models.Model.RearUplinkPort); 0 = the uplink is port 1.
	RearUplink int
}

// FDBEntry is one row of the br-lan forwarding database
// (/sys/class/net/br-lan/brforward, struct __fdb_entry).
type FDBEntry struct {
	MAC   string
	Port  int   // bridge port number (Port.BridgePort)
	Local bool  // one of the AP's own addresses
	Age   int64 // s since the MAC was last seen
}

type Radio struct {
	Iface, Phy  string
	Mode        string // iwinfo mode: "Master" (AP), "Client" (STA: mesh uplink), ...
	Band        string // "ng" (2.4 GHz) or "na" (5 GHz)
	SSID, BSSID string
	Channel     int
	Width       int // MHz
	TxPower     int
	// TxPowerMode is the controller's power setting the radio runs
	// (translate.TxAuto ... TxCustom); "" reports translate.TxCustom
	TxPowerMode string `json:",omitempty"`
	TxMin       int
	TxMax       int
	Noise       int
	NSS         int
	HWName      string
	Encryption  string
	VHT, HE     bool // hardware supports 802.11ac / ax
	Survey      Survey
	// NoSurvey: the collector cannot read channel busy time (jio-mtk), so
	// the radio reports no channel utilization rather than a measured 0%.
	NoSurvey bool `json:",omitempty"`
	// NoTxCounters: the driver gives no per-station TX packet/retry counts
	// (jio-mtk), so station and VAP rows report no retries rather than 0%.
	NoTxCounters bool `json:",omitempty"`
	Stats        map[string]int64
	Stations     []Station
	// VAPs: on a phy-level Radio, one entry per AP interface on that radio
	// (each carries its own SSID, BSSID, Stats, Stations).
	VAPs []Radio
}

type Survey struct {
	Active, Busy, Rx, Tx int64 // ms, cumulative since boot
}

type Station struct {
	MAC                  string
	Signal, SignalAvg    int
	Noise                int
	Inactive             int64 // ms
	Connected            int64 // s
	Authorized           bool
	RxBytes, TxBytes     int64
	RxPackets, TxPackets int64
	RxRate, TxRate       int // kbit/s
	TxRetries, TxFailed  int64
	HT, VHT, HE          bool
	MHz                  int
	// NSS: the client's spatial streams in its best mode (HE, else VHT,
	// else HT) from wl sta_info's rate sets; 0 when unknown.
	NSS int
	// PowerSave: the AP holds the station as dozing (MediaTek stainfo
	// PSM 1): its unicast frames wait for it to wake and fetch them.
	PowerSave bool `json:",omitempty"`
}

type Port struct {
	Name, MAC        string
	Speed            int
	FullDuplex, Up   bool
	RxBytes, TxBytes int64
	RxPkts, TxPkts   int64
	// error/drop/multicast counters (/sys/class/net/<port>/statistics);
	// a real UAP's if_table row carries them (docs/reference/u6pro).
	RxErrors, TxErrors   int64
	RxDropped, TxDropped int64
	RxMulticast          int64
	BridgePort           int // port number in br-lan, 0 = not a br-lan member
}

// fdbRecordSize is sizeof(struct __fdb_entry): mac[6], port_no u8,
// is_local u8, ageing_timer_value u32 (USER_HZ ticks, host order:
// little-endian on the ARM Decos and the mipsle JCOW414), port_hi u8, pad[3].
const fdbRecordSize = 16

// ParseBrforward decodes the binary /sys/class/net/<br>/brforward.
func ParseBrforward(b []byte) []FDBEntry {
	var out []FDBEntry
	for off := 0; off+fdbRecordSize <= len(b); off += fdbRecordSize {
		r := b[off : off+fdbRecordSize]
		out = append(out, FDBEntry{
			MAC:   net.HardwareAddr(r[0:6]).String(),
			Port:  int(r[12])<<8 | int(r[6]),
			Local: r[7] != 0,
			Age:   int64(binary.LittleEndian.Uint32(r[8:12])) / 100,
		})
	}
	return out
}
