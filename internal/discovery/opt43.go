// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import "net"

// Opt43Controller is UniFi's sub-option of DHCP option 43 (vendor
// specific, RFC 2132 §8.4): code 0x01, length 4, the controller's IPv4
// address, e.g. 01 04 c0 a8 00 01 for 192.168.0.1 (Ubiquiti's help on
// adoption by DHCP option 43, "01:04:<IP in hex>").
const Opt43Controller byte = 0x01

// Opt43Controllers is the controller addresses in an option 43 value, in
// order: every sub-option Opt43Controller (a length that is a multiple of
// 4 is several addresses), skipping pad (0x00) and stopping at end (0xff)
// or at a sub-option that runs past the value. A value of exactly 4
// bytes is too short for the sub-option (6 bytes with an address), so it
// is read as a bare address (some servers are set up with "option 43
// ip"). Only unicast addresses count.
func Opt43Controllers(b []byte) []net.IP {
	var out []net.IP
	add := func(v []byte) {
		ip := net.IP(append([]byte(nil), v...))
		if ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
			if !ip.Equal(net.IPv4bcast) {
				out = append(out, ip)
			}
		}
	}
	if len(b) == 4 {
		add(b)
		return out
	}
	for i := 0; i < len(b); {
		c := b[i]
		if c == 0x00 {
			i++
			continue
		}
		if c == 0xff {
			break
		}
		if i+2 > len(b) || i+2+int(b[i+1]) > len(b) {
			break
		}
		v := b[i+2 : i+2+int(b[i+1])]
		if c == Opt43Controller && len(v) > 0 && len(v)%4 == 0 {
			for j := 0; j < len(v); j += 4 {
				add(v[j : j+4])
			}
		}
		i += 2 + len(v)
	}
	return out
}
