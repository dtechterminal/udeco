// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"encoding/binary"
	"errors"
	"math"
	"net"
	"time"
)

// Identity is what the unit announces: the same identity its inform
// payload reports (MAC, IP, model, firmware version, hostname, uptime,
// adoption state).
type Identity struct {
	MAC     net.HardwareAddr
	IP      net.IP     // IPv4; nil: no address yet (no MAC+IP TLV)
	Netmask net.IPMask // IP's (the announcement's directed broadcast); nil: none
	// Hostname, Platform (the short model, UAL6), Model (the model TLV,
	// the same code on a UniFi AP), Version (the inform's "version",
	// 6.6.77.15402), Firmware (the long firmware string, TFirmware) and
	// ESSID (optional)
	Hostname, Platform, Model, Version, Firmware, ESSID string
	Uptime                                              time.Duration
	// Default: factory default (unadopted); Locating: Locate is on;
	// DHCP, DHCPBound: the address is the DHCP client's, and bound
	Default, Locating, DHCP, DHCPBound bool
}

// Valid reports whether id can be announced: a 6-byte MAC.
func (id Identity) Valid() bool { return len(id.MAC) == 6 }

// Field caps: a frame stays well under one Ethernet MTU.
const (
	maxHostname = 64
	maxString   = 128
	maxESSID    = 32
)

func clip(s string, n int) []byte {
	if len(s) > n {
		s = s[:n]
	}
	return []byte(s)
}

func flag(b bool) []byte {
	if b {
		return []byte{1}
	}
	return []byte{0}
}

func u32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

// ErrIdentity: the identity has no 6-byte MAC.
var ErrIdentity = errors.New("discovery: identity without a MAC")

// tlvs is the identity as TLVs, in the order of the published U7PG2
// frame (ubnt.py): MAC+IP, MAC, uptime, hostname, platform, firmware,
// version, model, then the flags, the source MAC and the counter. The
// ESSID (absent from that frame) goes after the model.
func (id Identity) tlvs(seq uint32) ([]TLV, error) {
	if !id.Valid() {
		return nil, ErrIdentity
	}
	mac := append([]byte(nil), id.MAC...)
	var t []TLV
	if ip := id.IP.To4(); ip != nil && !ip.IsUnspecified() {
		t = append(t, TLV{TMACIP, append(append([]byte(nil), mac...), ip...)})
	}
	up := id.Uptime / time.Second
	if up < 0 {
		up = 0
	}
	t = append(t, TLV{TMAC, mac}, TLV{TUptime, u32(uint32(min(int64(up), math.MaxUint32)))})
	if id.Hostname != "" {
		t = append(t, TLV{THostname, clip(id.Hostname, maxHostname)})
	}
	if id.Platform != "" {
		t = append(t, TLV{TPlatform, clip(id.Platform, maxString)})
	}
	if id.Firmware != "" {
		t = append(t, TLV{TFirmware, clip(id.Firmware, maxString)})
	}
	if id.Version != "" {
		t = append(t, TLV{TVersion, clip(id.Version, maxString)})
	}
	if id.Model != "" {
		t = append(t, TLV{TModel, clip(id.Model, maxString)})
	}
	if id.ESSID != "" {
		t = append(t, TLV{TESSID, clip(id.ESSID, maxESSID)})
	}
	t = append(t, TLV{TDefault, flag(id.Default)}, TLV{TLocating, flag(id.Locating)},
		TLV{TDHCPClient, flag(id.DHCP)}, TLV{TDHCPBound, flag(id.DHCPBound)},
		TLV{TSourceMAC, mac}, TLV{TSeq, u32(seq)})
	return t, nil
}

// Announcement is the unit's periodic v2 frame (command 0x06, as the
// published U7PG2 frame). Hypothesis until a UAL6 capture: a UAL6 uses the
// same command for its own announcement.
func Announcement(id Identity, seq uint32) ([]byte, error) {
	t, err := id.tlvs(seq)
	if err != nil {
		return nil, err
	}
	return (&Packet{Version: Version2, Cmd: CmdV2Announce, TLVs: t}).Marshal()
}

// Reply answers probe: a v1 reply (command 0x00) to a v1 probe, the v2
// announcement frame to a v2 one.
func Reply(probe *Packet, id Identity, seq uint32) ([]byte, error) {
	if probe.Version == Version2 {
		return Announcement(id, seq)
	}
	t, err := id.tlvs(seq)
	if err != nil {
		return nil, err
	}
	return (&Packet{Version: Version1, Cmd: CmdV1, TLVs: t}).Marshal()
}

// Info is what a frame says about its sender.
type Info struct {
	MAC                                          net.HardwareAddr
	IP                                           net.IP
	Hostname, Platform, Model, Version, Firmware string
	ESSID                                        string
	Uptime                                       time.Duration
	// Default: the 0x17 flag (DefaultKnown false: absent or malformed)
	Default, DefaultKnown bool
}

// Info decodes the fields Identity sets; a value of the wrong size is
// skipped, as Wireshark flags it.
func (p *Packet) Info() Info {
	var in Info
	for _, t := range p.TLVs {
		v := t.Value
		switch t.Type {
		case TMAC:
			if len(v) == 6 && in.MAC == nil {
				in.MAC = net.HardwareAddr(append([]byte(nil), v...))
			}
		case TMACIP:
			if len(v) == 10 && in.IP == nil {
				in.IP = net.IP(append([]byte(nil), v[6:]...))
				if in.MAC == nil {
					in.MAC = net.HardwareAddr(append([]byte(nil), v[:6]...))
				}
			}
		case TUptime:
			if len(v) == 4 {
				in.Uptime = time.Duration(binary.BigEndian.Uint32(v)) * time.Second
			}
		case THostname:
			in.Hostname = string(v)
		case TPlatform:
			in.Platform = string(v)
		case TModel, TModelV1:
			if in.Model == "" {
				in.Model = string(v)
			}
		case TVersion:
			in.Version = string(v)
		case TFirmware:
			in.Firmware = string(v)
		case TESSID:
			in.ESSID = string(v)
		case TDefault:
			switch len(v) {
			case 1:
				in.Default, in.DefaultKnown = v[0] == 1, true
			case 4: // nmap reads it in host order: either order's 1 counts
				in.Default, in.DefaultKnown = binary.BigEndian.Uint32(v) == 1 || binary.LittleEndian.Uint32(v) == 1, true
			}
		}
	}
	return in
}
