// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import "net"

// maxPeers bounds the link-layer sources a Conn remembers. A unicast
// renew needs one, the lease server's; a DISCOVER can draw offers from a
// few servers. A full table is emptied before a new server goes in: a
// server whose entry went is sent to the broadcast MAC with its unicast
// IP, which it still takes.
const maxPeers = 8

// notePeer records in peers the link-layer source (ll) a server's reply
// (payload, from src) came from, for the unicast renew to that server.
// Only a BOOTREPLY to own's chaddr counts: anything else any host sends to
// port 68 (any source IP) is never recorded, and the table never holds
// more than maxPeers.
func notePeer(peers map[string]net.HardwareAddr, own net.HardwareAddr, payload []byte, src net.IP, ll []byte) {
	if len(ll) != 6 || len(payload) < headerLen || payload[0] != bootReply ||
		!sameMAC(payload[28:34], own) || src == nil {
		return
	}
	k := src.String()
	if _, ok := peers[k]; !ok && len(peers) >= maxPeers {
		clear(peers)
	}
	peers[k] = append(net.HardwareAddr(nil), ll...)
}
