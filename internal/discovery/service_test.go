// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeConn records what the service sends.
type fakeConn struct {
	net.PacketConn
	mu   sync.Mutex
	sent []sent
}

type sent struct {
	b  []byte
	to string
}

func (c *fakeConn) WriteTo(b []byte, to net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, sent{append([]byte(nil), b...), to.String()})
	return len(b), nil
}

func (c *fakeConn) list() []sent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]sent(nil), c.sent...)
}

func udp(ip string) *net.UDPAddr { return &net.UDPAddr{IP: net.ParseIP(ip), Port: 41234} }

func newSvc(id *Identity, now *time.Time) (*Service, *fakeConn) {
	c := &fakeConn{}
	return &Service{Conn: c, Identity: func() (Identity, bool) { return *id, id.Valid() }, Now: func() time.Time { return *now }}, c
}

func TestHandleProbe(t *testing.T) {
	id, now := testID, time.Unix(1000, 0)
	s, c := newSvc(&id, &now)
	if _, ok := s.LastProbe(); ok {
		t.Fatal("a sighting before any probe")
	}
	s.Handle([]byte{1, 0, 0, 0}, udp("192.168.0.1"))
	got := c.list()
	if len(got) != 1 || got[0].to != "192.168.0.1:41234" {
		t.Fatalf("%v", got)
	}
	p, err := Parse(got[0].b)
	if err != nil || p.Version != 1 || p.Cmd != 0 {
		t.Fatalf("%v %+v", err, p)
	}
	if in := p.Info(); in.MAC.String() != testMAC.String() || in.Platform != "UAL6" || !in.Default {
		t.Fatalf("%+v", in)
	}
	sg, ok := s.LastProbe()
	if !ok || !sg.IP.Equal(net.IPv4(192, 168, 0, 1)) || sg.Version != 1 || !sg.At.Equal(now) {
		t.Fatalf("%+v", sg)
	}
	// a v2 probe gets the v2 frame; adopted, it is still answered
	id.Default = false
	s.Handle([]byte{2, 8, 0, 0}, udp("192.168.0.5"))
	got = c.list()
	if p, _ := Parse(got[1].b); len(got) != 2 || p.Version != 2 || p.Cmd != 6 || p.Info().Default {
		t.Fatalf("%v", got)
	}
	if sg, _ := s.LastProbe(); !sg.IP.Equal(net.IPv4(192, 168, 0, 5)) {
		t.Fatalf("%+v", sg)
	}
}

// Not answered: another device's frame, noise, a source off the LAN or
// the unit itself, an identity not known yet, a non-UDP source.
func TestHandleIgnores(t *testing.T) {
	id, now := testID, time.Unix(1000, 0)
	s, c := newSvc(&id, &now)
	ann, _ := Announcement(testID, 1)
	s.Handle(ann, udp("192.168.0.9"))
	s.Handle([]byte{1, 0, 0}, udp("192.168.0.9"))
	s.Handle([]byte{1, 0, 0, 0}, udp("8.8.8.8"))
	s.Handle([]byte{1, 0, 0, 0}, udp("192.168.1.9"))  // another subnet
	s.Handle([]byte{1, 0, 0, 0}, udp("192.168.0.23")) // the unit itself
	s.Handle([]byte{1, 0, 0, 0}, &net.TCPAddr{IP: net.IPv4(192, 168, 0, 9)})
	id.MAC = nil
	s.Handle([]byte{1, 0, 0, 0}, udp("192.168.0.9"))
	if got := c.list(); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	if _, ok := s.LastProbe(); ok {
		t.Fatal("a sighting")
	}
}

func TestLANSource(t *testing.T) {
	lan := testID
	none := testID
	none.IP, none.Netmask = nil, nil
	ll := testID
	ll.IP = net.IPv4(169, 254, 7, 7)
	for _, c := range []struct {
		src string
		id  Identity
		ok  bool
	}{
		{"192.168.0.1", lan, true},
		{"192.168.0.255", lan, true}, // in the subnet: the rule takes it (a broadcast never sources a packet)
		{"192.168.1.1", lan, false},
		{"169.254.3.4", lan, true},
		{"192.168.0.23", lan, false},
		{"127.0.0.1", lan, false},
		{"0.0.0.0", lan, false},
		{"255.255.255.255", lan, false},
		{"233.89.188.1", lan, false},
		{"8.8.8.8", lan, false},
		{"::1", lan, false},
		{"10.1.2.3", none, true},
		{"8.8.8.8", none, false},
		{"169.254.3.4", none, true},
		{"10.1.2.3", ll, true}, // a 169.254 unit: any private source
		{"169.254.7.7", ll, false},
	} {
		if got := LANSource(net.ParseIP(c.src), c.id); got != c.ok {
			t.Errorf("%s from %v: %v", c.src, c.id.IP, got)
		}
	}
}

// At most replyBurst answers at once, then replyRate a second.
func TestReplyRateLimit(t *testing.T) {
	id, now := testID, time.Unix(1000, 0)
	s, c := newSvc(&id, &now)
	for range 50 {
		s.Handle([]byte{1, 0, 0, 0}, udp("192.168.0.1"))
	}
	if n := len(c.list()); n != replyBurst {
		t.Fatalf("%d replies at once", n)
	}
	now = now.Add(time.Second)
	for range 50 {
		s.Handle([]byte{1, 0, 0, 0}, udp("192.168.0.1"))
	}
	if n := len(c.list()); n != replyBurst+replyRate {
		t.Fatalf("%d replies after a second", n)
	}
}

func TestAnnounce(t *testing.T) {
	id, now := testID, time.Unix(1000, 0)
	s, c := newSvc(&id, &now)
	s.Announce()
	got := c.list()
	if len(got) != 2 || got[0].to != "192.168.0.255:10001" || got[1].to != "233.89.188.1:10001" {
		t.Fatalf("%v", got)
	}
	p, err := Parse(got[0].b)
	if err != nil || p.Version != 2 || p.Cmd != CmdV2Announce {
		t.Fatalf("%v %+v", err, p)
	}
	// the counter moves on
	s.Announce()
	p2, _ := Parse(c.list()[2].b)
	a, _ := p.Get(TSeq)
	b, _ := p2.Get(TSeq)
	if string(a) == string(b) {
		t.Fatal("same counter")
	}
	// adopted or unknown: no announcement
	id.Default = false
	s.Announce()
	id.Default, id.MAC = true, nil
	s.Announce()
	if n := len(c.list()); n != 4 {
		t.Fatalf("%d sends", n)
	}
}

func TestAnnounceTargets(t *testing.T) {
	str := func(a []net.Addr) []string {
		var s []string
		for _, x := range a {
			s = append(s, x.String())
		}
		return s
	}
	id := testID
	id.IP, id.Netmask = net.IPv4(10, 1, 2, 3), net.CIDRMask(16, 32)
	if got := str(AnnounceTargets(id)); got[0] != "10.1.255.255:10001" || got[1] != "233.89.188.1:10001" {
		t.Fatal(got)
	}
	id.Netmask = nil
	if got := str(AnnounceTargets(id)); got[0] != "255.255.255.255:10001" {
		t.Fatal(got)
	}
	id.IP, id.Netmask = net.IPv4(169, 254, 1, 2), net.CIDRMask(16, 32)
	if got := str(AnnounceTargets(id)); got[0] != "255.255.255.255:10001" {
		t.Fatal(got)
	}
}

// Run over a real loopback socket: it announces at once and on its
// ticker, answers a probe, and stops (closing the socket) with ctx.
func TestRun(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	id := testID
	s := &Service{Conn: conn, Every: 20 * time.Millisecond,
		Identity: func() (Identity, bool) { return id, true },
		Targets:  func(Identity) []net.Addr { return []net.Addr{sink.LocalAddr()} },
		Accept:   func(net.IP, Identity) bool { return true }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	buf := make([]byte, 2048)
	for i := range 2 {
		sink.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, _, err := sink.ReadFrom(buf)
		if err != nil {
			t.Fatalf("announcement %d: %v", i, err)
		}
		if p, err := Parse(buf[:n]); err != nil || p.Cmd != CmdV2Announce {
			t.Fatalf("%v %+v", err, p)
		}
	}
	client, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.WriteTo([]byte{1, 0, 0, 0}, conn.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if from.String() != conn.LocalAddr().String() {
		t.Fatalf("reply from %s", from)
	}
	if p, err := Parse(buf[:n]); err != nil || p.Version != 1 {
		t.Fatalf("%v %+v", err, p)
	}
	if sg, ok := s.LastProbe(); !ok || !sg.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("%+v", sg)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop")
	}
	if _, err := conn.WriteTo([]byte{1}, sink.LocalAddr()); err == nil {
		t.Fatal("the socket is still open")
	}
}

func TestListen(t *testing.T) {
	c, err := Listen(context.Background(), "")
	if err != nil {
		t.Skipf("UDP %d not available here: %v", Port, err)
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); !ok || a.Port != Port {
		t.Fatalf("%v", c.LocalAddr())
	}
}
