// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import (
	"encoding/binary"
	"errors"
	"net"
)

// The raw transport (conn_linux.go) carries DHCP in hand-built IPv4/UDP
// datagrams on an AF_PACKET socket: the client must send from 0.0.0.0 and
// receive the server's replies before br-lan has an address, and the
// kernel's own UDP path would give a broadcast reply to the reverse-path
// filter first (no route back to the server yet). These are the pure
// parts, tested on every platform.

const (
	ClientPort = 68
	ServerPort = 67
	ipHdrLen   = 20
	udpHdrLen  = 8
)

// csum is the Internet checksum (RFC 1071) of b, starting from sum.
func csum(sum uint32, b []byte) uint16 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// buildIPv4UDP wraps payload in an IPv4 header (TTL 64, DF clear, id 0)
// and a UDP header with its checksum.
func buildIPv4UDP(src, dst net.IP, sport, dport uint16, payload []byte) []byte {
	s, d := ip4(src), ip4(dst)
	n := ipHdrLen + udpHdrLen + len(payload)
	b := make([]byte, n)
	b[0] = 0x45
	b[1] = 0x10 // DSCP: low delay, as udhcpc
	binary.BigEndian.PutUint16(b[2:], uint16(n))
	b[8] = 64
	b[9] = 17 // UDP
	copy(b[12:16], s)
	copy(b[16:20], d)
	binary.BigEndian.PutUint16(b[10:], csum(0, b[:ipHdrLen]))
	u := b[ipHdrLen:]
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(udpHdrLen+len(payload)))
	copy(u[udpHdrLen:], payload)
	// pseudo-header: src, dst, zero, protocol, UDP length
	var ph uint32
	for i := 0; i < 4; i += 2 {
		ph += uint32(s[i])<<8 | uint32(s[i+1])
		ph += uint32(d[i])<<8 | uint32(d[i+1])
	}
	ph += 17 + uint32(udpHdrLen+len(payload))
	c := csum(ph, u)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	return b
}

var errNotDHCP = errors.New("dhcpc: not a UDP datagram to the client port")

// parseIPv4UDP returns the UDP payload of an IPv4 datagram to dport, its
// source address, checking the IPv4 header checksum and lengths (the UDP
// checksum is the NIC's or the kernel's business on receive).
func parseIPv4UDP(b []byte, dport uint16) (payload []byte, src net.IP, err error) {
	if len(b) < ipHdrLen || b[0]>>4 != 4 {
		return nil, nil, errNotDHCP
	}
	ihl := int(b[0]&0x0f) * 4
	tot := int(binary.BigEndian.Uint16(b[2:]))
	if ihl < ipHdrLen || tot < ihl+udpHdrLen || tot > len(b) || b[9] != 17 {
		return nil, nil, errNotDHCP
	}
	if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 { // a fragment
		return nil, nil, errNotDHCP
	}
	if csum(0, b[:ihl]) != 0 {
		return nil, nil, errors.New("dhcpc: bad IPv4 header checksum")
	}
	u := b[ihl:tot]
	if binary.BigEndian.Uint16(u[2:]) != dport {
		return nil, nil, errNotDHCP
	}
	ul := int(binary.BigEndian.Uint16(u[4:]))
	if ul < udpHdrLen || ul > len(u) {
		return nil, nil, errNotDHCP
	}
	return u[udpHdrLen:ul], net.IP(append([]byte(nil), b[12:16]...)), nil
}
