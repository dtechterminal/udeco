// SPDX-License-Identifier: GPL-2.0-or-later

//go:build linux

package dhcpc

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// htons(ETH_P_IP).
const ethPIP = 0x0800>>8 | (0x0800&0xff)<<8

// clientFilter is classic BPF over a cooked (SOCK_DGRAM) IPv4 packet: UDP,
// not a fragment, destination port 68. Nothing else is queued.
var clientFilter = []unix.SockFilter{
	{Code: 0x30, K: 9},                        // ldb [9] (protocol)
	{Code: 0x15, Jt: 0, Jf: 6, K: 17},         // jeq #17
	{Code: 0x28, K: 6},                        // ldh [6] (flags, fragment offset)
	{Code: 0x45, Jt: 4, Jf: 0, K: 0x1fff},     // jset #0x1fff: a fragment
	{Code: 0xb1, K: 0},                        // ldxb 4*([0]&0xf)
	{Code: 0x48, K: 2},                        // ldh [x+2] (UDP destination)
	{Code: 0x15, Jt: 0, Jf: 1, K: ClientPort}, // jeq #68
	{Code: 0x06, K: 0x40000},                  // ret: keep
	{Code: 0x06, K: 0},                        // ret: drop
}

type rawConn struct {
	mu      sync.Mutex
	fd      int
	ifindex int
	mac     net.HardwareAddr
	// peers: the link-layer source each server address last replied from
	// (the unicast renew goes there): replies to our chaddr only, at most
	// maxPeers (notePeer)
	peers map[string]net.HardwareAddr
}

// Open opens the client's AF_PACKET socket on ifname (an IPv4 cooked
// socket with clientFilter attached before the bind, so nothing
// unfiltered is queued). It changes nothing on the interface.
func Open(ifname string, mac net.HardwareAddr) (Conn, error) {
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		return nil, err
	}
	if len(mac) == 0 {
		mac = ifi.HardwareAddr
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dhcpc: socket: %w", err)
	}
	fail := func(what string, err error) (Conn, error) {
		unix.Close(fd)
		return nil, fmt.Errorf("dhcpc: %s %s: %w", what, ifname, err)
	}
	fprog := unix.SockFprog{Len: uint16(len(clientFilter)), Filter: &clientFilter[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		return fail("filter", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: ethPIP, Ifindex: ifi.Index}); err != nil {
		return fail("bind", err)
	}
	return &rawConn{fd: fd, ifindex: ifi.Index, mac: mac, peers: map[string]net.HardwareAddr{}}, nil
}

func (c *rawConn) Send(msg []byte, src, to net.IP) error {
	c.mu.Lock()
	fd := c.fd
	dst := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if to != nil {
		if m, ok := c.peers[to.String()]; ok {
			dst = m
		}
	}
	c.mu.Unlock()
	if fd < 0 {
		return net.ErrClosed
	}
	var frame []byte
	if to == nil {
		frame = buildIPv4UDP(net.IPv4zero, net.IPv4bcast, ClientPort, ServerPort, msg)
	} else {
		frame = buildIPv4UDP(src, to, ClientPort, ServerPort, msg)
	}
	sa := &unix.SockaddrLinklayer{Protocol: ethPIP, Ifindex: c.ifindex, Halen: 6}
	copy(sa.Addr[:], dst)
	return unix.Sendto(fd, frame, 0, sa)
}

func (c *rawConn) Recv(d time.Duration) ([]byte, error) {
	c.mu.Lock()
	fd := c.fd
	c.mu.Unlock()
	if fd < 0 {
		return nil, net.ErrClosed
	}
	tv := unix.NsecToTimeval(max(d, time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return nil, err
	}
	b := make([]byte, 1600)
	n, from, err := unix.Recvfrom(fd, b, 0)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
		return nil, ErrTimeout
	}
	if err != nil {
		return nil, err
	}
	payload, srcIP, err := parseIPv4UDP(b[:n], ClientPort)
	if err != nil {
		return nil, ErrTimeout // not ours: as if nothing came
	}
	if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Halen == 6 {
		c.mu.Lock()
		notePeer(c.peers, c.mac, payload, srcIP, ll.Addr[:6])
		c.mu.Unlock()
	}
	return payload, nil
}

func (c *rawConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd < 0 {
		return nil
	}
	err := unix.Close(c.fd)
	c.fd = -1
	return err
}
