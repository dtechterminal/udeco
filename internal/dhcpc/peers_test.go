// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import (
	"net"
	"testing"
)

// The unicast renew's peer table takes only replies to the client's own
// chaddr and never grows past maxPeers, whatever a LAN host sends to port
// 68 from however many source addresses.
func TestNotePeerBounded(t *testing.T) {
	own := net.HardwareAddr{0xb0, 0xa7, 0xb9, 0x3e, 0x17, 0}
	other := net.HardwareAddr{0x02, 0, 0, 0, 0, 9}
	srvMAC := []byte{0x24, 0x5a, 0x4c, 1, 2, 3}
	reply := func(op byte, ch net.HardwareAddr) []byte {
		return (&Message{Op: op, XID: 7, CHAddr: ch}).Marshal()
	}
	peers := map[string]net.HardwareAddr{}
	srv := net.IPv4(192, 168, 0, 1)

	notePeer(peers, own, reply(bootRequest, own), srv, srvMAC)
	notePeer(peers, own, reply(bootReply, other), srv, srvMAC)
	notePeer(peers, own, []byte{bootReply, 1, 6}, srv, srvMAC) // not DHCP
	notePeer(peers, own, reply(bootReply, own), srv, srvMAC[:4])
	if len(peers) != 0 {
		t.Fatalf("recorded what is no reply to us: %v", peers)
	}
	notePeer(peers, own, reply(bootReply, own), srv, srvMAC)
	if got := peers[srv.String()]; got.String() != net.HardwareAddr(srvMAC).String() {
		t.Fatalf("the server's reply: %v", peers)
	}

	// a flood from spoofed sources, even with our chaddr, stays bounded
	for i := range 10000 {
		ip := net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))
		notePeer(peers, own, reply(bootReply, own), ip, []byte{2, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)})
		if len(peers) > maxPeers {
			t.Fatalf("after %d sources: %d peers", i+1, len(peers))
		}
	}
	// a known server's entry is updated in place, never clearing the table
	full := map[string]net.HardwareAddr{}
	for i := range maxPeers {
		notePeer(full, own, reply(bootReply, own), net.IPv4(10, 0, 0, byte(i)), srvMAC)
	}
	notePeer(full, own, reply(bootReply, own), net.IPv4(10, 0, 0, 0), []byte{2, 0, 0, 0, 0, 1})
	if len(full) != maxPeers || full["10.0.0.0"].String() != "02:00:00:00:00:01" {
		t.Errorf("%d peers, %v", len(full), full["10.0.0.0"])
	}
}
