// SPDX-License-Identifier: GPL-2.0-or-later

package apstate

import (
	"fmt"
	"github.com/dtechterminal/udeco/internal/models"
	"github.com/dtechterminal/udeco/internal/rf"
	"github.com/dtechterminal/udeco/internal/translate"
	"slices"
	"sort"
	"strings"
)

// Fields returns the inform fields that describe the AP's radios, VAPs,
// clients, ports and system, in the shape a UniFi AP sends (docs/internals.md).
// prev (may be nil) is the previous snapshot, for channel-use deltas.
// wlanIDs maps an SSID to the controller's WLAN id (from system_cfg), so the
// controller can tie a VAP to its WLAN.
// Profile carries per-band radio capability words of the UniFi model we
// present (nil = none). Hardware facts (channel, power range, NSS, 11ac)
// still come from the AP itself.
type RadioCaps struct {
	IEEEModes, RadioCaps, RadioCaps2 int64
	HasDFS, HasFCCDFS                bool
}

// CfgInfo is what the controller's system_cfg says about VAPs: the WLAN id
// per SSID and the device name (athN) per SSID and radio.
type CfgInfo struct {
	IDs     map[string]string // ssid -> wlan id
	DevName map[string]string // ssid + "|" + radio name (wifiN, ra0) -> devname (athN, wifi1ap1, rai1)
	// GuestVAP: devnames of guest VAPs (aaa.N.is_guest). Authorized: guest
	// MACs the portal let in (filled by the daemon).
	GuestVAP   map[string]bool
	Authorized map[string]bool
	// RadioNames: band -> the radio_table name to report for the first
	// radio of that band (models.DecoAgentRadioNames: MediaTek ra0/rai0).
	// nil, or a band it lacks: wifiN by position (Qualcomm, as a U7PG2).
	// The controller derives VAP devnames from these names.
	RadioNames map[string]string
	// DevNameBand: ssid + "|" + band -> devname, for VAPs whose system_cfg
	// parent is not the radio name reported now (a system_cfg built for
	// other radio names). DevName wins when it has the VAP.
	DevNameBand map[string]string
}

// radioNames are the radio_table names of rs, in order: info.RadioNames for
// the first radio of a band, wifiN (N = position) otherwise.
func (info CfgInfo) radioNames(rs []Radio) []string {
	out := make([]string, len(rs))
	used := map[string]bool{}
	for i, r := range rs {
		n := info.RadioNames[r.Band]
		if n == "" || used[n] {
			n = translate.PositionalRadioName(i)
		}
		used[n] = true
		out[i] = n
	}
	return out
}

// devName is the controller's devname of the VAP for ssid on the radio
// reported as radio, on band ("" when system_cfg has none).
func (info CfgInfo) devName(ssid, radio, band string) string {
	if d := info.DevName[ssid+"|"+radio]; d != "" {
		return d
	}
	return info.DevNameBand[ssid+"|"+band]
}

func (s *Snapshot) Fields(prev *Snapshot, info CfgInfo, caps map[string]RadioCaps) map[string]any {
	return s.FieldsWith(prev, info, caps, nil)
}

// FieldsWith is Fields with the VAP and station counters made monotonic by
// mc (counters.go); nil reports them as read. mc.Begin must have been
// called for this reading.
func (s *Snapshot) FieldsWith(prev *Snapshot, info CfgInfo, caps map[string]RadioCaps, mc *Counters) map[string]any {
	m := map[string]any{
		"uptime":   s.Uptime,
		"ip":       s.IP,
		"netmask":  s.Netmask,
		"uplink":   "eth0",
		"has_eth1": false,
		"sys_stats": map[string]any{
			"loadavg_1": fmt.Sprintf("%.2f", s.Load[0]), "loadavg_5": fmt.Sprintf("%.2f", s.Load[1]),
			"loadavg_15": fmt.Sprintf("%.2f", s.Load[2]),
			"mem_total":  s.MemTotal, "mem_used": s.MemTotal - s.MemFree - s.MemBuf - s.MemCache,
			"mem_buffer": s.MemBuf,
		},
	}
	if s.Gateway != "" {
		m["gateway_ip"] = s.Gateway
	}
	// system-stats: what the controller graphs as CPU / Memory (strings, like a UAP)
	cpu := 0.0
	if prev != nil && s.CPUTotal > prev.CPUTotal {
		dt, di := s.CPUTotal-prev.CPUTotal, s.CPUIdle-prev.CPUIdle
		cpu = 100 * float64(dt-di) / float64(dt)
	}
	mem := 0.0
	if s.MemTotal > 0 {
		mem = 100 * float64(s.MemTotal-s.MemFree-s.MemBuf-s.MemCache) / float64(s.MemTotal)
	}
	m["system-stats"] = map[string]any{"cpu": fmt.Sprintf("%.1f", cpu), "mem": fmt.Sprintf("%.1f", mem), "uptime": fmt.Sprintf("%d", s.Uptime)}

	// The uplink port becomes eth0 (a U7PG2 reports a single eth interface).
	phys := s.physPorts()
	if p := s.uplinkPort(); p != nil {
		m["if_table"] = []map[string]any{{
			"name": "eth0", "mac": s.MAC, "ip": s.IP, "netmask": s.Netmask, "up": p.Up,
			"speed": p.Speed, "full_duplex": p.FullDuplex, "num_port": max(1, len(phys)),
			"rx_bytes": p.RxBytes, "tx_bytes": p.TxBytes, "rx_packets": p.RxPkts, "tx_packets": p.TxPkts,
			"rx_errors": p.RxErrors, "tx_errors": p.TxErrors, "rx_dropped": p.RxDropped, "tx_dropped": p.TxDropped,
			"rx_multicast": p.RxMulticast,
			// The controller merges this row into the stored uplink
			// (XCfthFC.getUpdatedUplink), so after a mesh spell the old
			// wireless keys stay; the topology draws a mesh health bar while
			// uplink.signal is non-zero (docs/internals.md). Overwrite them.
			"signal": 0, "rssi": 0, "is_mesh_v3": false,
		}}
	}
	// port_table: the physical Ethernet ports, as a UAP with two ports
	// reports them (port 1 "Main" = the uplink port, then the rest); the
	// controller keeps port_idx/media/poe/speed_caps and shows the row as
	// port_stats (gliBtHTTrWRd, docs/internals.md). An in-wall model numbers
	// its front ports from 1 and the rear uplink jack last (RearUplink).
	if len(phys) > 0 {
		rear := s.RearUplink > 0 && s.uplinkPort() != nil
		var rows []map[string]any
		for i, p := range phys {
			idx, name := i+1, "Main"
			if i == 1 {
				name = "Secondary"
			} else if i > 1 {
				name = fmt.Sprintf("Port %d", i+1)
			}
			if rear && i == 0 {
				idx, name = s.RearUplink, "PoE In + Data"
			} else if rear {
				idx = i // front ports from 1; more ports than the model has go after the uplink
				if i >= s.RearUplink {
					idx = i + 1
				}
				name = fmt.Sprintf("Port %d", idx)
			}
			speed := p.Speed
			if !p.Up || speed < 0 {
				speed = 0
			}
			uplink := i == 0 && p.Up
			row := map[string]any{
				"port_idx": idx, "name": name, "media": "GE", "ifname": p.Name,
				"poe_caps": 0, "port_poe": false, "speed_caps": 1048623, // 10/100/1000, autoneg
				"enable": true, "autoneg": true, "op_mode": "switch",
				"up": p.Up, "speed": speed, "full_duplex": p.Up && p.FullDuplex,
				"is_uplink": uplink,
				"rx_bytes":  p.RxBytes, "tx_bytes": p.TxBytes, "rx_packets": p.RxPkts, "tx_packets": p.TxPkts,
			}
			// mac_table: the wired clients behind a downlink port. A model
			// with the ACCESS_POINT_SWITCH feature (U6-IW and the other
			// in-wall APs) gets them listed as wired clients on that port
			// (lTGxQKc, docs/internals.md).
			if !uplink && p.BridgePort > 0 {
				row["mac_table"] = s.portMACs(p.BridgePort)
			}
			rows = append(rows, row)
		}
		if rear {
			sort.SliceStable(rows, func(a, b int) bool { return rows[a]["port_idx"].(int) < rows[b]["port_idx"].(int) })
		}
		m["port_table"] = rows
		m["has_eth1"] = len(phys) > 1
		// lldp_table: the neighbours lldpd hears, on the ports as numbered
		// above. A neighbour on anything else (a bridge, a VLAN) is left out.
		var lldp []map[string]any
		for _, n := range s.LLDP {
			for _, row := range rows {
				if row["ifname"] != n.Port {
					continue
				}
				e := map[string]any{"local_port_idx": row["port_idx"], "local_port_name": n.Port, "is_wired": true,
					"chassis_id": n.ChassisID, "port_id": n.PortID}
				if n.ChassisDes != "" {
					e["chassis_descr"] = n.ChassisDes
				}
				if n.PortDescr != "" {
					e["port_descr"] = n.PortDescr
				}
				lldp = append(lldp, e)
			}
		}
		if lldp != nil {
			m["lldp_table"] = lldp
		}
	}

	var radios, rstats, vaps []map[string]any
	var nsta, nextAth, allSat int
	rnames := info.radioNames(s.Radios)
	for i, r := range s.Radios {
		name := rnames[i]
		ht := fmt.Sprintf("%d", r.Width)
		txMode := r.TxPowerMode
		if txMode == "" {
			txMode = translate.TxCustom // the reading's power, no preset known
		}
		radios = append(radios, map[string]any{
			"name": name, "radio": r.Band, "channel": r.Channel, "ht": ht,
			"min_txpower": r.TxMin, "max_txpower": r.TxMax, "nss": r.NSS,
			"tx_power": r.TxPower, "tx_power_mode": txMode,
			"radio_caps": 0, "antenna_gain": 3, "builtin_antenna": true, "builtin_ant_gain": 3,
			"is_11ac": r.VHT, "is_11ax": r.HE,
		})
		if c, ok := caps[r.Band]; ok {
			rr := radios[len(radios)-1]
			rr["ieee_modes"], rr["radio_caps"], rr["radio_caps2"] = c.IEEEModes, c.RadioCaps, c.RadioCaps2
			if r.Band == "na" {
				rr["has_dfs"], rr["has_fccdfs"] = c.HasDFS, c.HasFCCDFS
			}
		}
		cuTotal, cuRx, cuTx := 0, 0, 0
		if prev != nil {
			if pr := prev.radio(r.Phy); pr != nil {
				if d := r.Survey.Active - pr.Survey.Active; d > 0 {
					cuTotal, cuRx, cuTx = cuPcts(r.Survey.Busy-pr.Survey.Busy, r.Survey.Rx-pr.Survey.Rx, r.Survey.Tx-pr.Survey.Tx, d)
				}
			}
		}
		// the controller takes channel utilization from radio_table[].athstats
		// (UAP inform parser), not from radio_table_stats
		// interference = busy time that isn't our own rx/tx (neighbours,
		// noise): the airtime graph stacks self tx + self rx + interference
		cuInterf := max(0, cuTotal-cuRx-cuTx)
		avail := min(100, 100+cuRx+cuTx-cuTotal) // airtime others leave (satisfaction.go)
		ath := map[string]any{"name": name, "ast_txto": 0, "ast_cst": 0, "ast_be_xmit": 0}
		rs := map[string]any{
			"name": name, "radio": r.Band, "channel": r.Channel, "tx_power": r.TxPower,
			"num_sta": 0, "user-num_sta": 0, "guest-num_sta": 0, "noise": r.Noise,
		}
		if !r.NoSurvey {
			// a radio without busy time leaves the cu_* keys out: a 0% the
			// controller shows as an idle, interference-free channel would
			// be invented (the Garage AP read 0% beside a 31% Deco)
			cu := map[string]any{"cu_total": cuTotal, "cu_self_rx": cuRx, "cu_self_tx": cuTx, "cu_interf": cuInterf}
			for k, v := range cu {
				ath[k], rs[k] = v, v
			}
			radios[len(radios)-1]["cu_interf"] = cuInterf
		}
		radios[len(radios)-1]["athstats"] = ath
		rstats = append(rstats, rs)

		radioSta, radioSat := 0, 0
		for _, v := range r.VAPs {
			vname := info.devName(v.SSID, name, r.Band)
			if vname == "" {
				vname = fmt.Sprintf("ath%d", nextAth)
			}
			nextAth++
			if v.Mode == "Client" {
				// mesh child: this STA is the wireless uplink, not a user VAP.
				// Its SSID is the vwire one, whose devname is the downlink VAP's.
				vname = fmt.Sprintf("ath%d", nextAth-1)
				m["uplink"] = vname
				vaps = append(vaps, uplinkVAP(vname, name, r, v, s.ARP))
				continue
			}
			guest := info.GuestVAP[vname]
			// counters: as read, or monotonic per VAP name and station MAC
			var vc vapCounters
			if mc != nil {
				vc = mc.vap(vname, v.Iface, v.Stats, v.Stations)
			} else {
				vc = rawVAPCounters(v)
			}
			stas := []map[string]any{}
			satReal, satAnom := 0, 0 // sum of the clients' satisfaction_real, their anomaly bits
			for i, st := range v.Stations {
				sc := vc.Stations[i]
				row := map[string]any{
					"mac": st.MAC, "authorized": st.Authorized,
					"signal": st.Signal, "noise": st.Noise, "rssi": st.Signal - st.Noise,
					"tx_rate": st.TxRate, "rx_rate": st.RxRate,
					// AP's point of view: tx = to the client, rx = from it.
					"tx_bytes": sc["tx_bytes"], "rx_bytes": sc["rx_bytes"],
					"tx_packets": sc["tx_packets"], "rx_packets": sc["rx_packets"],
					"tx_retries": sc["tx_retries"],
					"uptime":     st.Connected, "idletime": st.Inactive / 1000,
					"is_11n": st.HT, "is_11ac": st.VHT, "is_11ax": st.HE,
					"channel": r.Channel, "radio": r.Band, "essid": v.SSID, "bssid": v.BSSID,
					"state": 15, "state_ht": st.HT, "state_pwrmgt": false,
					"is_guest": guest,
				}
				if r.NoTxCounters {
					delete(row, "tx_retries")
				} else {
					staRetryFields(row, sc["tx_packets"], sc["tx_retries"], sc["tx_failed"], sc["tx_success"])
				}
				if guest {
					// portal state; WPA authorization stays in the AP
					row["authorized"] = info.Authorized[strings.ToLower(st.MAC)]
				}
				if ip, ok := s.ARP[st.MAC]; ok {
					row["ip"] = ip
				}
				// chwidth: index into 20/40/80/160 MHz (controller: NRLJigwa,
				// enum HT_20=0 .. HT_160=3); without it the panel guesses 20
				if w, ok := map[int]int{20: 0, 40: 1, 80: 2, 160: 3}[st.MHz]; ok {
					row["chwidth"] = w
				}
				// nss: the client's spatial streams; the client list's
				// Technology column shows it as "WiFi 5 (1x1)" (real
				// U6 Pro sta_table rows carry it)
				if st.NSS > 0 {
					row["nss"] = st.NSS
				}
				sr := staSatisfaction(st, r.Band == "na", avail, s.Time)
				row["satisfaction"], row["satisfaction_real"], row["satisfaction_now"] = sr.Reported, sr.Real, sr.Now
				row["anomalies"] = sr.Anomalies
				satReal, satAnom = satReal+sr.Real, satAnom|sr.Anomalies
				stas = append(stas, row)
			}
			radioSta += len(v.Stations)
			// per-VAP Wi-Fi counters (the device panel's Tx Retry/Dropped):
			// summed over the associated clients (sta_info)
			sig := 0
			for _, st := range v.Stations {
				sig += st.Signal
			}
			nd := vc.Netdev
			vap := map[string]any{
				"name": vname, "radio_name": name, "radio": r.Band,
				"essid": v.SSID, "bssid": v.BSSID, "channel": r.Channel, "tx_power": r.TxPower,
				"state": "RUN", "up": true, "usage": "user", "is_guest": guest,
				"num_sta": len(v.Stations), "sta_table": stas,
				"rx_bytes": nd["rx_bytes"], "tx_bytes": nd["tx_bytes"],
				"rx_packets": nd["rx_packets"], "tx_packets": nd["tx_packets"],
				"rx_errors": nd["rx_errors"], "tx_errors": nd["tx_errors"],
				"rx_dropped": nd["rx_dropped"], "tx_dropped": nd["tx_dropped"],
				"ccq": 1000,
				"bw":  r.Width, "extchannel": 0,
			}
			if !r.NoTxCounters {
				vap["tx_retries"], vap["tx_combined_retries"] = vc.Retries, vc.Retries
				vap["wifi_tx_attempts"], vap["wifi_tx_dropped"] = vc.TxPkts+vc.Retries, vc.Failed
				vap["tx_total"], vap["tx_success"] = vc.TxPkts, vc.Success
			}
			if n := len(v.Stations); n > 0 {
				vap["avg_client_signal"] = sig / n
				// VAP = mean of its clients; radio and AP = mean over their clients
				vap["satisfaction"], vap["satisfaction_real"] = satClamp(satReal/n), min(100, satReal/n)
				vap["anomalies"] = satAnom
				radioSat, allSat = radioSat+satReal, allSat+satReal
			}
			if id, ok := info.IDs[v.SSID]; ok {
				vap["id"] = id
			}
			vaps = append(vaps, vap)
		}
		nsta += radioSta
		rs["num_sta"], rs["user-num_sta"] = radioSta, radioSta
		if radioSta > 0 {
			radios[len(radios)-1]["athstats"].(map[string]any)["satisfaction"] = satClamp(radioSat / radioSta)
			rs["satisfaction"] = satClamp(radioSat / radioSta)
		}
	}
	if mc != nil {
		// rows sharing a VAP name (or a station listed on two vifs) carry
		// the same totals: the ones after this whole reading
		mc.finish(vaps)
	}
	if up, _ := m["uplink"].(string); up != "eth0" {
		if it, ok := m["if_table"].([]map[string]any); ok && len(it) > 0 {
			it[0]["up"] = false // no cable: the uplink is wireless
		}
	}
	if nsta > 0 {
		m["satisfaction"] = satClamp(allSat / nsta)
	}
	satPrune(s.Time)
	m["radio_table"] = radios
	m["radio_table_stats"] = rstats
	m["vap_table"] = vaps
	m["num_sta"] = nsta
	m["user-num_sta"] = nsta
	m["stat"] = map[string]any{"user-num_sta": nsta}
	return m
}

func (s *Snapshot) radio(phy string) *Radio {
	for i := range s.Radios {
		if s.Radios[i].Phy == phy {
			return &s.Radios[i]
		}
	}
	return nil
}

// uplinkPort: the port named by UplinkName; else the wired port the
// gateway is behind; failing that, the wired port that is up (prefer a "lan"
// port, as on the OnHub where the cable is in its LAN port).
func (s *Snapshot) uplinkPort() *Port {
	for i := range s.Ports {
		if s.UplinkName != "" && s.Ports[i].Name == s.UplinkName {
			return &s.Ports[i]
		}
	}
	if p := s.gatewayPort(); p != nil {
		return p
	}
	var best *Port
	for i := range s.Ports {
		p := &s.Ports[i]
		if !p.Up {
			continue
		}
		if best == nil || strings.HasPrefix(p.Name, "lan") {
			best = p
		}
	}
	return best
}

// gatewayPort: the up port whose br-lan FDB entry holds the gateway's MAC
// (nil when the gateway is not in the ARP table or not behind a wired port).
func (s *Snapshot) gatewayPort() *Port {
	if s.Gateway == "" {
		return nil
	}
	for mac, ip := range s.ARP {
		if ip != s.Gateway {
			continue
		}
		for _, e := range s.FDB {
			if e.MAC != mac || e.Local {
				continue
			}
			for i := range s.Ports {
				if p := &s.Ports[i]; p.Up && p.BridgePort == e.Port {
					return p
				}
			}
		}
	}
	return nil
}

// portMACs: the mac_table rows of one br-lan port, one per MAC (the
// youngest entry when a MAC shows up on more than one VLAN). The FDB carries
// no VLAN, so every row is on VLAN 1, the untagged LAN.
// PortMACs is the mac_table of the wired clients learned on br-lan port
// number port (Port.BridgePort).
func (s *Snapshot) PortMACs(port int) []map[string]any { return s.portMACs(port) }

func (s *Snapshot) portMACs(port int) []map[string]any { return MACRows(s.FDB, port, 1, s.MAC) }

// MACRows: the mac_table rows of the MACs learned on bridge port number
// port of one bridge's FDB (one row per MAC, its youngest entry), all on
// VLAN vlan; the bridge's own addresses and own are left out.
func MACRows(fdb []FDBEntry, port, vlan int, own string) []map[string]any {
	age := map[string]int64{}
	var order []string
	for _, e := range fdb {
		if e.Port != port || e.Local || e.MAC == own {
			continue
		}
		if a, ok := age[e.MAC]; !ok {
			order = append(order, e.MAC)
		} else if a <= e.Age {
			continue
		}
		age[e.MAC] = e.Age
	}
	rows := []map[string]any{}
	for _, mac := range order {
		rows = append(rows, map[string]any{"mac": mac, "age": age[mac], "vlan": vlan, "static": false})
	}
	return rows
}

// physPorts: the physical Ethernet ports, the uplink port first. Virtual
// devices (no MAC: teql0 and the like) are left out.
func (s *Snapshot) physPorts() []Port {
	up := s.uplinkPort()
	var out []Port
	if up != nil {
		out = append(out, *up)
	}
	for i := range s.Ports {
		p := &s.Ports[i]
		if p == up || p.MAC == "" || strings.HasPrefix(p.Name, "teql") {
			continue
		}
		out = append(out, *p)
	}
	return out
}

// cuPcts is the channel use over active: busy, own rx and own tx time as
// percentages, each rounded (pct). Own rx and tx are part of the busy time,
// but two parts rounded up on their own can stack above the rounded total
// (12.5 % + 12.5 % of a 25 % busy time as 13 % + 13 %); then the part that
// rounding raised most (rx on a tie) gives back the excess. Own counters
// that really exceed the busy time keep their figures.
func cuPcts(busy, rx, tx, active int64) (cuTotal, cuRx, cuTx int) {
	cuTotal, cuRx, cuTx = pct(busy, active), pct(rx, active), pct(tx, active)
	if rx < 0 || tx < 0 || rx+tx > busy {
		return
	}
	for cuRx+cuTx > cuTotal {
		// raised by rounding, in units of active/100
		upRx, upTx := int64(cuRx)*active-100*rx, int64(cuTx)*active-100*tx
		if cuRx > 0 && (upRx >= upTx || cuTx == 0) {
			cuRx--
		} else {
			cuTx--
		}
	}
	return
}

func pct(a, b int64) int {
	if b <= 0 || a < 0 {
		return 0
	}
	v := int((a*200 + b) / (2 * b)) // rounded: 0.8 % own airtime is 1 %, not 0
	if v > 100 {
		v = 100
	}
	return v
}

// InfoFromCfg reads WLAN ids and VAP device names from a system_cfg text.
func InfoFromCfg(systemCfg string) CfgInfo {
	info := CfgInfo{IDs: WLANIDs(systemCfg), DevName: map[string]string{}, GuestVAP: map[string]bool{},
		DevNameBand: map[string]string{}}
	f := map[string]map[string]string{}
	radios := map[string]map[string]string{}
	for _, line := range strings.Split(systemCfg, "\n") {
		k, v, ok := strings.Cut(line, "=")
		parts := strings.Split(k, ".")
		if !ok || len(parts) != 3 || parts[0] != "wireless" && parts[0] != "radio" {
			continue
		}
		sec := f
		if parts[0] == "radio" {
			sec = radios
		}
		if sec[parts[1]] == nil {
			sec[parts[1]] = map[string]string{}
		}
		sec[parts[1]][parts[2]] = v
	}
	parentBand := map[string]string{}
	for _, r := range radios {
		if r["phyname"] != "" {
			parentBand[r["phyname"]] = cfgRadioBand(r["phyname"], r["ieee_mode"])
		}
	}
	for _, w := range f {
		if w["ssid"] != "" && w["parent"] != "" && w["devname"] != "" {
			info.DevName[w["ssid"]+"|"+w["parent"]] = w["devname"]
			b, ok := parentBand[w["parent"]]
			if !ok {
				b = cfgRadioBand(w["parent"], "")
			}
			if b != "" {
				info.DevNameBand[w["ssid"]+"|"+b] = w["devname"]
			}
		}
	}
	for _, d := range translate.GuestPolicy(translate.ParseCfg(systemCfg)).Devnames {
		info.GuestVAP[d] = true
	}
	return info
}

// cfgRadioBand is the band of a system_cfg radio: from its ieee_mode
// (11nght20, 11naht40, 11acvht80, 11axhe160_6e, ...), else from the radio
// names UniFi uses (wifi0/ra0 2.4 GHz, wifi1/rai0 5 GHz, wifi2 6 GHz); ""
// when neither tells.
func cfgRadioBand(phy, mode string) string {
	switch {
	case strings.Contains(mode, "6e"):
		return "6e"
	case strings.Contains(mode, "ng"):
		return "ng"
	case mode != "":
		return "na"
	}
	band, _ := translate.RadioNameBand(phy)
	return band
}

// WLANIDs reads ssid -> wlan id from a system_cfg text (wireless.N.ssid and
// wireless.N.id lines). Values other than ids and ssids are not read.
func WLANIDs(systemCfg string) map[string]string {
	ssid := map[string]string{}
	id := map[string]string{}
	for _, line := range strings.Split(systemCfg, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.HasPrefix(k, "wireless.") {
			continue
		}
		parts := strings.Split(k, ".")
		if len(parts) != 3 {
			continue
		}
		switch parts[2] {
		case "ssid":
			ssid[parts[1]] = v
		case "id":
			id[parts[1]] = v
		}
	}
	out := map[string]string{}
	for n, s := range ssid {
		if i, ok := id[n]; ok && s != "" {
			out[s] = i
		}
	}
	return out
}

// RadioNames maps the radio names we report (wifiN, by position) to the UCI
// band of that radio ("2g"/"5g").
func (s *Snapshot) RadioNames() map[string]string {
	m := map[string]string{}
	for i, r := range s.Radios {
		b := rf.Legacy(r.Band)
		if b == "" {
			b = rf.Legacy(rf.Band5G) // a radio of no known band counts as 5 GHz
		}
		m[translate.PositionalRadioName(i)] = b
	}
	return m
}

// Describe summarises the AP for models.Suggest.
func (s *Snapshot) Describe() models.AP {
	var d models.AP
	seen := map[string]bool{}
	for _, r := range s.Radios {
		b := r.Band
		if !seen[b] {
			seen[b] = true
			d.Bands = append(d.Bands, b)
		}
		d.NSS = max(d.NSS, r.NSS)
		g := 4
		if r.VHT {
			g = 5
		}
		if r.HE {
			g = 6
		}
		d.Gen = max(d.Gen, g)
	}
	return d
}

// uplinkVAP is the vap_table row of a wireless (mesh) uplink: the STA's own
// BSSID, the parent's BSSID as ap_mac, and the link figures from the parent's
// row in the STA's assoclist (rates in kbit/s).
func uplinkVAP(vname, radioName string, r, v Radio, neigh map[string]string) map[string]any {
	row := map[string]any{
		"name": vname, "radio_name": radioName, "radio": r.Band,
		"essid": v.SSID, "bssid": v.BSSID, "channel": r.Channel, "tx_power": r.TxPower,
		"state": "RUN", "up": true, "usage": "uplink", "is_guest": false, "is_wds": true,
		"num_sta": 0, "sta_table": []map[string]any{},
		"rx_bytes": v.Stats["rx_bytes"], "tx_bytes": v.Stats["tx_bytes"],
		"rx_packets": v.Stats["rx_packets"], "tx_packets": v.Stats["tx_packets"],
	}
	if len(v.Stations) > 0 {
		// The controller resolves the uplink from this VAP's sta_table: the
		// parent's vwire BSSID, matched against its vwire_vap_table.
		p := v.Stations[0]
		row["sta_table"] = []map[string]any{{
			"mac": p.MAC, "ap_mac": p.MAC, "bssid": v.BSSID, "essid": v.SSID,
			"signal": p.Signal, "noise": p.Noise, "rssi": p.Signal - p.Noise,
			"tx_rate": p.TxRate, "rx_rate": p.RxRate,
			"tx_bytes": p.TxBytes, "rx_bytes": p.RxBytes, "tx_packets": p.TxPackets, "rx_packets": p.RxPackets,
			"uptime": p.Connected, "idletime": p.Inactive / 1000,
			"channel": r.Channel, "radio": r.Band, "is_11ac": p.VHT, "is_11n": p.HT, "authorized": true, "state": 15,
		}}
		// serialno = the parent's device MAC: the controller resolves the
		// uplink device from it (a site mesh ESSID doesn't carry one).
		if dev := ParentDevice(p.MAC, neigh); dev != "" {
			row["sta_table"].([]map[string]any)[0]["serialno"] = dev
		}
		row["num_sta"] = 1
		row["ap_mac"] = p.MAC
		row["signal"], row["rssi"], row["noise"] = p.Signal, p.Signal-p.Noise, p.Noise
		row["tx_rate"], row["rx_rate"] = p.TxRate, p.RxRate
		row["uptime"] = p.Connected
	} else {
		row["up"], row["state"] = false, "INIT"
	}
	return row
}

// ParentDevice finds the parent AP's own MAC among the neighbours: UniFi VAP
// BSSIDs keep the device MAC's middle four bytes (5e:11:22:33:44:04 is a VAP of
// 40:11:22:33:44:01). Exactly one match, or nothing.
func ParentDevice(bssid string, neigh map[string]string) string {
	b := strings.ToLower(bssid)
	if len(b) != 17 {
		return ""
	}
	found := ""
	for mac := range neigh {
		m := strings.ToLower(mac)
		if len(m) == 17 && m != b && m[3:14] == b[3:14] {
			if found != "" && found != m {
				return ""
			}
			found = m
		}
	}
	return found
}

// SiblingDevice is ParentDevice for a scanned BSS, with neigh holding both
// ARP entries (mac -> ip) and bridge-learned MACs (mac -> ""). sibling: some
// LAN device shares the BSSID's middle four bytes, so the BSS is another AP
// of the LAN. dev: that AP's MAC, when it is one device: the only match, or
// the only match with an IP when a sibling shows several MACs on the wire
// (bridge and port addresses differ in the first and last byte).
func SiblingDevice(bssid string, neigh map[string]string) (dev string, sibling bool) {
	b := strings.ToLower(bssid)
	if len(b) != 17 {
		return "", false
	}
	var all, withIP []string
	for mac, ip := range neigh {
		m := strings.ToLower(mac)
		if len(m) == 17 && m != b && m[3:14] == b[3:14] && !slices.Contains(all, m) {
			all = append(all, m)
			if ip != "" {
				withIP = append(withIP, m)
			}
		}
	}
	switch {
	case len(all) == 0:
		return "", false
	case len(all) == 1:
		return all[0], true
	case len(withIP) == 1:
		return withIP[0], true
	}
	return "", true
}

// LANDevices is s.ARP plus the MACs br-lan learned from the wire (the AP's
// own left out) with no IP: the other APs of the LAN show in the bridge's
// FDB through their broadcasts even when this AP never spoke IP to them,
// which is when ARP alone left them out (Decos rarely talk to each other).
func LANDevices(s *Snapshot) map[string]string {
	m := make(map[string]string, len(s.ARP)+len(s.FDB))
	for mac, ip := range s.ARP {
		m[strings.ToLower(mac)] = ip
	}
	for _, e := range s.FDB {
		if mac := strings.ToLower(e.MAC); !e.Local && mac != "" {
			if _, ok := m[mac]; !ok {
				m[mac] = ""
			}
		}
	}
	return m
}

// IfnamesByDevname maps the controller's VAP devnames (wifi0ap5, rai1) to the
// AP's interfaces (phy0-ap2, wl12), through system_cfg's ssid|radio ->
// devname (ssid|band when the radio names differ).
func (s *Snapshot) IfnamesByDevname(info CfgInfo) map[string]string {
	m := map[string]string{}
	rnames := info.radioNames(s.Radios)
	for i, r := range s.Radios {
		for _, v := range r.VAPs {
			if d := info.devName(v.SSID, rnames[i], r.Band); d != "" {
				m[d] = v.Iface
			}
		}
	}
	return m
}
