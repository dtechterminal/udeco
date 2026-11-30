// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// DHCP message types (option 53, RFC 2132 §9.6).
const (
	MsgDiscover = 1
	MsgOffer    = 2
	MsgRequest  = 3
	MsgDecline  = 4
	MsgAck      = 5
	MsgNak      = 6
	MsgRelease  = 7
)

// Option codes the client reads or sends.
const (
	optPad         = 0
	optSubnetMask  = 1
	optRouter      = 3
	optDNS         = 6
	optHostname    = 12
	optVendor      = 43 // vendor-specific information: UniFi sub-option 1 is the controller
	optRequestedIP = 50
	optLeaseTime   = 51
	optMsgType     = 53
	optServerID    = 54
	optParamList   = 55
	optMaxSize     = 57
	optT1          = 58
	optT2          = 59
	optVendorClass = 60
	optClientID    = 61
	optEnd         = 255
)

const (
	bootRequest = 1
	bootReply   = 2
	// headerLen is the fixed BOOTP header up to the options' magic cookie.
	headerLen = 236
	// minLen is BOOTP's minimum message (RFC 1542 §2.1): some relays drop
	// shorter ones.
	minLen = 300
	// flagBroadcast asks the server to broadcast its reply: the client
	// has no address yet to receive a unicast one on.
	flagBroadcast = 0x8000
)

var magicCookie = [4]byte{99, 130, 83, 99}

// Message is a DHCP message: the BOOTP fields the client uses and the
// options, by code, as received (an option split over several instances
// is concatenated, RFC 3396).
type Message struct {
	Op      byte
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  net.IP
	YIAddr  net.IP
	SIAddr  net.IP
	GIAddr  net.IP
	CHAddr  net.HardwareAddr
	Options map[byte][]byte
	// order keeps the options in the order they were set (Marshal).
	order []byte
}

// SetOption sets an option (replacing an earlier one with the same code).
func (m *Message) SetOption(code byte, v []byte) {
	if m.Options == nil {
		m.Options = map[byte][]byte{}
	}
	if _, ok := m.Options[code]; !ok {
		m.order = append(m.order, code)
	}
	m.Options[code] = v
}

// Type is option 53 (0 when absent or malformed).
func (m *Message) Type() byte {
	if v := m.Options[optMsgType]; len(v) == 1 {
		return v[0]
	}
	return 0
}

// IPOption is a single-address option (nil when absent or not 4 bytes).
func (m *Message) IPOption(code byte) net.IP {
	if v := m.Options[code]; len(v) >= 4 {
		return net.IP(append([]byte(nil), v[:4]...))
	}
	return nil
}

// IPsOption is a list-of-addresses option.
func (m *Message) IPsOption(code byte) []net.IP {
	v := m.Options[code]
	var out []net.IP
	for len(v) >= 4 {
		out = append(out, net.IP(append([]byte(nil), v[:4]...)))
		v = v[4:]
	}
	return out
}

// U32Option is a 32-bit option (ok false when absent or malformed).
func (m *Message) U32Option(code byte) (uint32, bool) {
	if v := m.Options[code]; len(v) == 4 {
		return binary.BigEndian.Uint32(v), true
	}
	return 0, false
}

func ip4(ip net.IP) []byte {
	if v := ip.To4(); v != nil {
		return v
	}
	return make([]byte, 4)
}

// Marshal encodes the message, padded to BOOTP's 300-byte minimum.
func (m *Message) Marshal() []byte {
	b := make([]byte, headerLen, minLen+64)
	b[0] = m.Op
	b[1] = 1 // htype ethernet
	b[2] = 6 // hlen
	binary.BigEndian.PutUint32(b[4:], m.XID)
	binary.BigEndian.PutUint16(b[8:], m.Secs)
	binary.BigEndian.PutUint16(b[10:], m.Flags)
	copy(b[12:16], ip4(m.CIAddr))
	copy(b[16:20], ip4(m.YIAddr))
	copy(b[20:24], ip4(m.SIAddr))
	copy(b[24:28], ip4(m.GIAddr))
	copy(b[28:44], m.CHAddr)
	b = append(b, magicCookie[:]...)
	// message type first (RFC 2131 does not require it; some servers
	// look for it there)
	codes := m.order
	if _, ok := m.Options[optMsgType]; ok {
		codes = append([]byte{optMsgType}, without(m.order, optMsgType)...)
	}
	for _, c := range codes {
		v := m.Options[c]
		for len(v) > 255 {
			b = append(b, c, 255)
			b = append(b, v[:255]...)
			v = v[255:]
		}
		b = append(b, c, byte(len(v)))
		b = append(b, v...)
	}
	b = append(b, optEnd)
	for len(b) < minLen {
		b = append(b, optPad)
	}
	return b
}

func without(xs []byte, x byte) []byte {
	var out []byte
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

var errShort = errors.New("dhcpc: short message")

// Parse decodes a DHCP message (a BOOTP message with the magic cookie).
func Parse(b []byte) (*Message, error) {
	if len(b) < headerLen+4 {
		return nil, errShort
	}
	if b[1] != 1 || b[2] != 6 {
		return nil, fmt.Errorf("dhcpc: hardware type %d/%d, want ethernet", b[1], b[2])
	}
	if [4]byte(b[headerLen:headerLen+4]) != magicCookie {
		return nil, errors.New("dhcpc: no DHCP magic cookie")
	}
	cp := func(s []byte) net.IP { return net.IP(append([]byte(nil), s...)) }
	m := &Message{
		Op:     b[0],
		XID:    binary.BigEndian.Uint32(b[4:]),
		Secs:   binary.BigEndian.Uint16(b[8:]),
		Flags:  binary.BigEndian.Uint16(b[10:]),
		CIAddr: cp(b[12:16]), YIAddr: cp(b[16:20]), SIAddr: cp(b[20:24]), GIAddr: cp(b[24:28]),
		CHAddr:  net.HardwareAddr(append([]byte(nil), b[28:34]...)),
		Options: map[byte][]byte{},
	}
	o := b[headerLen+4:]
	for len(o) > 0 {
		c := o[0]
		if c == optEnd {
			break
		}
		if c == optPad {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return nil, fmt.Errorf("dhcpc: option %d truncated", c)
		}
		v := append([]byte(nil), o[2:2+int(o[1])]...)
		if old, ok := m.Options[c]; ok {
			v = append(old, v...) // RFC 3396: split options concatenate
		} else {
			m.order = append(m.order, c)
		}
		m.Options[c] = v
		o = o[2+int(o[1]):]
	}
	return m, nil
}
