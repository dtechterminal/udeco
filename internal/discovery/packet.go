// SPDX-License-Identifier: GPL-2.0-or-later

// Package discovery is UniFi device discovery on UDP 10001 (the
// "Ubiquiti Discovery Protocol", UBDP) for udeco firmware: the periodic
// announcement of an unadopted device, the reply to a discovery request,
// and what a controller's DHCP option 43 says (opt43.go). The firmware's
// DHCP client hands its lease over in lease.json (lease.go).
//
// The wire format comes from public sources only, nothing from Ubiquiti
// binaries:
//
//   - Wireshark's dissector, epan/dissectors/packet-ubdp.c (GPL-2.0+):
//     the header (version, command, a 16-bit big-endian payload length)
//     and the TLV list (a type byte, a 16-bit big-endian length, the
//     value), with the type numbers and their value sizes;
//   - Nmap's ubiquiti-discovery.nse (Tom Sellers): the v1 probe
//     01 00 00 00 and the v2 probe 02 08 00 00, the v1 reply command 0x00,
//     the v2 reply commands 0x06/0x09/0x0b, the "length matches the
//     packet" check, and 0x17 (default: 1 = unmanaged, 0 = adopted);
//   - the unofficial UniFi guide (jrjparks.github.io/unofficial-unifi-guide):
//     a factory-default device announces to multicast 233.89.188.1;
//   - MatrixEditor/ubnt-discovery-tool (ubnt.py): a published v2 command
//     0x06 frame from a U7PG2, whose TLV order the announcement follows.
//
// What none of them settles (design §13 item 4, packet fidelity) is
// marked as such where it is used; a capture of a real UAL6 is still
// owed.
package discovery

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Port is the discovery port, both ends.
const Port = 10001

// Header fields.
const (
	// Version1 and Version2 are the two protocol versions in use.
	Version1 byte = 1
	Version2 byte = 2
	// CmdV1 is the only v1 command: a request (no TLVs) or a reply.
	CmdV1 byte = 0x00
	// CmdV2Announce is the v2 command of a device's own frame (the U7PG2
	// sample, and a v2 reply nmap accepts).
	CmdV2Announce byte = 0x06
	// CmdV2Probe is nmap's v2 request.
	CmdV2Probe byte = 0x08
)

// TLV types (packet-ubdp.c names in brackets).
const (
	TMAC         byte = 0x01 // [UB_HW_ADDR] 6 bytes
	TMACIP       byte = 0x02 // [UB_HW_IP_ADDR] MAC (6) + IPv4 (4)
	TFirmware    byte = 0x03 // [UB_FIRMWARE_FULL] string
	TUptime      byte = 0x0a // [UB_UPTIME] uint32 seconds
	THostname    byte = 0x0b // [UB_HOSTNAME] string
	TPlatform    byte = 0x0c // [UB_PRODUCT] short model ("U7PG2", "UAL6")
	TESSID       byte = 0x0d // [UB_ESSID] string
	TWMode       byte = 0x0e // [UB_WLAN_MODE] 1 byte
	TSeq         byte = 0x12 // [UB_SEQ_NUM] uint32
	TSourceMAC   byte = 0x13 // [UB_HW_ADDR_3] 6 bytes (the serial's MAC)
	TModelV1     byte = 0x14 // [UB_TYPE] string (nmap: "model, v1")
	TModel       byte = 0x15 // [UB_MODEL] string
	TVersion     byte = 0x16 // [UB_FIRMWARE] short version ("6.0.21.13673")
	TDefault     byte = 0x17 // [UB_DEFAULT] 1 or 4 bytes: 1 = factory default
	TLocating    byte = 0x18 // [UB_LOCATING] 1 or 4 bytes
	TDHCPClient  byte = 0x19 // [UB_DHCP_CLIENT] 1 byte
	TDHCPBound   byte = 0x1a // [UB_DHCP_CLIENT_BOUND] 1 byte
	TSSHDPort    byte = 0x1c // [UB_SSHD_PORT] uint16
	headerLen         = 4
	tlvHeaderLen      = 3
	// maxTLVs bounds what Parse takes from one frame.
	maxTLVs = 256
)

// TLV is one field of a frame.
type TLV struct {
	Type  byte
	Value []byte
}

// Packet is one discovery frame.
type Packet struct {
	Version, Cmd byte
	TLVs         []TLV
}

// Parse errors.
var (
	ErrShort   = errors.New("discovery: shorter than its header")
	ErrVersion = errors.New("discovery: not version 1 or 2")
	ErrLength  = errors.New("discovery: the header's length is not the payload's")
	ErrTLV     = errors.New("discovery: a TLV runs past the payload")
	ErrTooMany = errors.New("discovery: too many TLVs")
)

// Parse reads one frame. It is strict, as nmap's parser is: version 1 or
// 2, the header's length exactly the payload's, every TLV whole. The
// values are copies (b may be a reused read buffer).
func Parse(b []byte) (*Packet, error) {
	if len(b) < headerLen {
		return nil, ErrShort
	}
	p := &Packet{Version: b[0], Cmd: b[1]}
	if p.Version != Version1 && p.Version != Version2 {
		return nil, ErrVersion
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if n != len(b)-headerLen {
		return nil, ErrLength
	}
	payload := append([]byte(nil), b[headerLen:]...)
	for len(payload) > 0 {
		if len(p.TLVs) == maxTLVs {
			return nil, ErrTooMany
		}
		if len(payload) < tlvHeaderLen {
			return nil, ErrTLV
		}
		l := int(binary.BigEndian.Uint16(payload[1:3]))
		if l > len(payload)-tlvHeaderLen {
			return nil, ErrTLV
		}
		p.TLVs = append(p.TLVs, TLV{Type: payload[0], Value: payload[tlvHeaderLen : tlvHeaderLen+l : tlvHeaderLen+l]})
		payload = payload[tlvHeaderLen+l:]
	}
	return p, nil
}

// Marshal is the frame on the wire.
func (p *Packet) Marshal() ([]byte, error) {
	n := 0
	for _, t := range p.TLVs {
		if len(t.Value) > 0xffff {
			return nil, fmt.Errorf("discovery: TLV 0x%02x: %d bytes", t.Type, len(t.Value))
		}
		n += tlvHeaderLen + len(t.Value)
	}
	if n > 0xffff {
		return nil, fmt.Errorf("discovery: payload of %d bytes", n)
	}
	b := make([]byte, headerLen, headerLen+n)
	b[0], b[1] = p.Version, p.Cmd
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	for _, t := range p.TLVs {
		b = append(b, t.Type, byte(len(t.Value)>>8), byte(len(t.Value)))
		b = append(b, t.Value...)
	}
	return b, nil
}

// IsProbe reports whether p is a discovery request: a v1 frame or a v2
// probe (nmap's 02 08), with no TLVs.
func (p *Packet) IsProbe() bool {
	if len(p.TLVs) != 0 {
		return false
	}
	return p.Version == Version1 && p.Cmd == CmdV1 || p.Version == Version2 && p.Cmd == CmdV2Probe
}

// Get is the first value of type t (ok false: none).
func (p *Packet) Get(t byte) ([]byte, bool) {
	for _, x := range p.TLVs {
		if x.Type == t {
			return x.Value, true
		}
	}
	return nil, false
}
