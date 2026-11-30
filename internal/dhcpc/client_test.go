// SPDX-License-Identifier: GPL-2.0-or-later

package dhcpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/discovery"
)

// ---------------------------------------------------------------- fakes

// sent is one message the client sent, as the fake network saw it.
type sent struct {
	msg     *Message
	src, to net.IP
}

// fakeConn is the client's end of an in-memory network to fakeServer.
type fakeConn struct {
	toServer chan sent
	toClient chan []byte
}

func (c *fakeConn) Send(b []byte, src, to net.IP) error {
	m, err := Parse(b)
	if err != nil {
		return err
	}
	c.toServer <- sent{m, src, to}
	return nil
}

func (c *fakeConn) Recv(d time.Duration) ([]byte, error) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case b := <-c.toClient:
		return b, nil
	case <-t.C:
		return nil, ErrTimeout
	}
}

func (c *fakeConn) Close() error { return nil }

// fakeServer answers DISCOVER and REQUEST like a DHCP server on br-lan.
type fakeServer struct {
	mu       sync.Mutex
	silent   bool     // answer nothing
	offers   []net.IP // addresses to offer in turn (the last repeats)
	lease    uint32   // option 51, s
	opt43    []byte   // option 43 ("" none)
	nakRenew bool     // NAK a renew (ciaddr set)
	reqs     []sent   // every message the client sent
	given    map[uint32]net.IP
	id       net.IP // server identifier and router
}

func newFakeServer() *fakeServer {
	return &fakeServer{offers: []net.IP{net.IPv4(192, 168, 0, 23)}, lease: 3600,
		opt43: []byte{1, 4, 192, 168, 0, 1}, given: map[uint32]net.IP{}, id: net.IPv4(192, 168, 0, 1).To4()}
}

func (s *fakeServer) set(f func(*fakeServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *fakeServer) sentMsgs() []sent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs)
}

func (s *fakeServer) serve(ctx context.Context, c *fakeConn) {
	for {
		var in sent
		select {
		case <-ctx.Done():
			return
		case in = <-c.toServer:
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, in)
		out := s.reply(in)
		s.mu.Unlock()
		if out != nil {
			select {
			case c.toClient <- out.Marshal():
			case <-ctx.Done():
				return
			}
		}
	}
}

func (s *fakeServer) reply(in sent) *Message {
	if s.silent {
		return nil
	}
	m := in.msg
	r := &Message{Op: bootReply, XID: m.XID, CHAddr: m.CHAddr, Flags: m.Flags}
	opts := func(typ byte, yi net.IP) *Message {
		r.YIAddr = yi
		r.SetOption(optMsgType, []byte{typ})
		r.SetOption(optServerID, s.id)
		if typ == MsgNak {
			return r
		}
		r.SetOption(optSubnetMask, []byte{255, 255, 255, 0})
		r.SetOption(optRouter, s.id)
		r.SetOption(optDNS, []byte{192, 168, 0, 1, 1, 1, 1, 1})
		lt := make([]byte, 4)
		binary.BigEndian.PutUint32(lt, s.lease)
		r.SetOption(optLeaseTime, lt)
		if s.opt43 != nil {
			r.SetOption(optVendor, s.opt43)
		}
		return r
	}
	switch m.Type() {
	case MsgDiscover:
		ip := s.offers[0]
		if len(s.offers) > 1 {
			s.offers = s.offers[1:]
		}
		s.given[m.XID] = ip.To4()
		return opts(MsgOffer, ip.To4())
	case MsgRequest:
		if !m.CIAddr.IsUnspecified() { // renew or rebind
			if s.nakRenew {
				return opts(MsgNak, nil)
			}
			return opts(MsgAck, m.CIAddr.To4())
		}
		if req := m.IPOption(optRequestedIP); req != nil {
			return opts(MsgAck, req)
		}
	}
	return nil
}

// fakeLink keeps br-lan's addresses and checks I1: once the interface has
// an IPv4 address it never has none.
type fakeLink struct {
	mu    sync.Mutex
	addrs []string
	ops   []string
	had   bool
	empty []string // ops that left it without IPv4 after it had one
	route string
	onDel func(cidr string) // called before a delete
	// secondaries: a delete of a primary takes its secondaries with it
	// (same network and mask, added after it), as the kernel does with
	// promote_secondaries=0, the Deco's setting
	secondaries bool
}

func (l *fakeLink) AddAddr(_ context.Context, cidr string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ops = append(l.ops, "add "+cidr)
	if slices.Contains(l.addrs, cidr) {
		return fmt.Errorf("RTNETLINK answers: File exists")
	}
	l.addrs = append(l.addrs, cidr)
	l.had = true
	return nil
}

func (l *fakeLink) DelAddr(_ context.Context, cidr string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.onDel != nil {
		l.onDel(cidr)
	}
	l.ops = append(l.ops, "del "+cidr)
	i := slices.Index(l.addrs, cidr)
	if i < 0 {
		return fmt.Errorf("RTNETLINK answers: Cannot assign requested address")
	}
	l.addrs = slices.Delete(l.addrs, i, i+1)
	if l.secondaries && isPrimary(l.addrs[:i], cidr) {
		l.addrs = slices.DeleteFunc(l.addrs, func(a string) bool { return sameSubnet(a, cidr) })
	}
	if l.had && len(l.addrs) == 0 {
		l.empty = append(l.empty, "del "+cidr)
	}
	return nil
}

// isPrimary: no address before cidr shares its network and mask.
func isPrimary(before []string, cidr string) bool {
	return !slices.ContainsFunc(before, func(a string) bool { return sameSubnet(a, cidr) })
}

func (l *fakeLink) EnsureDefault(_ context.Context, gw string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.route == "" {
		l.route = gw
	}
	return nil
}

func (l *fakeLink) state() (addrs, ops, empty []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.addrs), slices.Clone(l.ops), slices.Clone(l.empty)
}

var testMAC = net.HardwareAddr{0x5c, 0xe9, 0x31, 0x0a, 0x0b, 0x0c}

const testLL = "169.254.11.12/16"

type harness struct {
	t      *testing.T
	srv    *fakeServer
	link   *fakeLink
	c      *Client
	lease  string
	cancel context.CancelFunc
	done   chan error
	logs   *logBuf
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// start runs a client against srv; tune adjusts the options first.
func start(t *testing.T, srv *fakeServer, tune func(*Options)) *harness {
	t.Helper()
	conn := &fakeConn{toServer: make(chan sent, 64), toClient: make(chan []byte, 64)}
	h := &harness{t: t, srv: srv, link: &fakeLink{}, lease: filepath.Join(t.TempDir(), "lease.json"),
		done: make(chan error, 1), logs: &logBuf{}}
	o := Options{Dev: "br-lan", MAC: testMAC, Hostname: "udeco", VendorClass: VendorClassUniFi,
		Conn: conn, Link: h.link, LeaseFile: h.lease, LinkLocal: testLL,
		FallbackAfter: 300 * time.Millisecond, Retry: 40 * time.Millisecond, MaxRetry: 120 * time.Millisecond,
		MinRenew: 40 * time.Millisecond, Logf: h.logs.logf, DefaultRoute: true,
		Forbidden: func(ip net.IP) bool { return ip.Equal(net.IPv4(192, 168, 0, 1)) }}
	if tune != nil {
		tune(&o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go srv.serve(ctx, conn)
	c := New(o)
	h.c = c
	go func() { h.done <- c.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.done:
		case <-time.After(5 * time.Second):
			t.Error("client did not stop")
		}
		if _, _, empty := h.link.state(); len(empty) > 0 {
			t.Errorf("br-lan left without IPv4 by %v (I1)", empty)
		}
	})
	return h
}

// until waits for cond (up to d).
func (h *harness) until(d time.Duration, what string, cond func() bool) {
	h.t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	addrs, ops, _ := h.link.state()
	h.t.Fatalf("timed out waiting for %s; addrs %v ops %v\nlog:\n%s", what, addrs, ops, h.logs)
}

func (h *harness) has(cidr string) bool {
	addrs, _, _ := h.link.state()
	return slices.Contains(addrs, cidr)
}

// ---------------------------------------------------------------- tests

// A lease binds the address, writes the lease file the inform URL
// resolution reads (internal/discovery), with option 43 and the DNS
// servers, and asks for option 43 with the UniFi vendor class.
func TestBindWritesLease(t *testing.T) {
	srv := newFakeServer()
	h := start(t, srv, nil)
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	h.until(time.Second, "the lease file", func() bool { _, err := os.Stat(h.lease); return err == nil })

	li, err := discovery.ReadLease(h.lease)
	if err != nil {
		t.Fatal(err)
	}
	if a := li.Addresses(); len(a) != 1 || !a[0].Equal(net.IPv4(192, 168, 0, 23)) {
		t.Errorf("discovery reads addresses %v", a)
	}
	if c := li.Controllers(); len(c) != 1 || !c[0].Equal(net.IPv4(192, 168, 0, 1)) {
		t.Errorf("discovery reads option 43 controllers %v", c)
	}
	if r := li.Resolvers(); len(r) != 2 {
		t.Errorf("discovery reads resolvers %v", r)
	}
	b, _ := os.ReadFile(h.lease)
	for _, want := range []string{`"opt43_hex":"0104c0a80001"`, `"lease_s":3600`, `"obtained":"`, `"router":["192.168.0.1"]`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("lease file %s: no %s", b, want)
		}
	}
	if h.link.route != "192.168.0.1" {
		t.Errorf("default route %q, want via the router", h.link.route)
	}
	d := srv.sentMsgs()[0].msg
	if d.Type() != MsgDiscover || d.Flags != flagBroadcast || string(d.Options[optVendorClass]) != "ubnt" ||
		!bytes.Contains(d.Options[optParamList], []byte{optVendor}) {
		t.Errorf("DISCOVER: type %d flags %#x vendor %q params %v", d.Type(), d.Flags, d.Options[optVendorClass], d.Options[optParamList])
	}
	if _, ops, _ := h.link.state(); slices.Contains(ops, "add "+testLL) {
		t.Errorf("link-local fallback with a lease in time: %v", ops)
	}
}

// No lease within FallbackAfter puts the link-local address on; the client
// keeps asking, and a lease that comes later replaces it (added first).
func TestFallbackLinkLocalThenLease(t *testing.T) {
	srv := newFakeServer()
	srv.silent = true
	h := start(t, srv, nil)
	h.until(2*time.Second, "the link-local fallback", func() bool { return h.has(testLL) })
	n := len(srv.sentMsgs())
	time.Sleep(200 * time.Millisecond)
	if len(srv.sentMsgs()) == n {
		t.Fatal("no DISCOVER after the fallback: the client stopped asking")
	}
	srv.set(func(s *fakeServer) { s.silent = false })
	h.until(2*time.Second, "the lease after the fallback", func() bool { return h.has("192.168.0.23/24") && !h.has(testLL) })
	_, ops, _ := h.link.state()
	if ia, id := slices.Index(ops, "add 192.168.0.23/24"), slices.Index(ops, "del "+testLL); ia < 0 || id < ia {
		t.Errorf("ops %v: the lease must go on before the fallback goes", ops)
	}
}

// The gateway's address (192.168.0.1, the CFE's and TP-Link's default),
// an offer's own router or server address are never taken.
func TestForbiddenOffersIgnored(t *testing.T) {
	srv := newFakeServer()
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 1), net.IPv4(192, 168, 0, 1), net.IPv4(192, 168, 0, 42)}
	h := start(t, srv, func(o *Options) { o.FallbackAfter = time.Hour })
	h.until(3*time.Second, "the allowed lease", func() bool { return h.has("192.168.0.42/24") })
	if h.has("192.168.0.1/24") {
		t.Fatal("holds 192.168.0.1")
	}
	for _, s := range srv.sentMsgs() {
		if ip := s.msg.IPOption(optRequestedIP); s.msg.Type() == MsgRequest && ip.Equal(net.IPv4(192, 168, 0, 1)) {
			t.Fatal("requested 192.168.0.1")
		}
	}
	c := New(Options{MAC: testMAC})
	offer := &Message{YIAddr: net.IPv4(10, 0, 0, 5).To4()}
	offer.SetOption(optRouter, []byte{10, 0, 0, 5})
	if c.forbidden(offer.YIAddr, offer) == "" {
		t.Error("an offer of its own router address is taken")
	}
	if c.forbidden(net.IPv4(169, 254, 1, 1), nil) == "" {
		t.Error("a link-local offer is taken")
	}
}

// At T1 the client renews by unicast to the server (ciaddr set) and keeps
// its address; the lease file is rewritten.
func TestRenewUnicast(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1 // T1 0.5 s
	h := start(t, srv, nil)
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	h.until(3*time.Second, "a renew", func() bool {
		for _, s := range srv.sentMsgs() {
			if s.msg.Type() == MsgRequest && !s.msg.CIAddr.IsUnspecified() && s.to != nil {
				return true
			}
		}
		return false
	})
	var renew sent
	for _, s := range srv.sentMsgs() {
		if s.msg.Type() == MsgRequest && !s.msg.CIAddr.IsUnspecified() {
			renew = s
			break
		}
	}
	if !renew.to.Equal(net.IPv4(192, 168, 0, 1)) || !renew.src.Equal(net.IPv4(192, 168, 0, 23)) ||
		renew.msg.Options[optServerID] != nil || renew.msg.Options[optRequestedIP] != nil || renew.msg.Flags != 0 {
		t.Errorf("renew: to %v from %v server id %v requested %v flags %#x", renew.to, renew.src,
			renew.msg.Options[optServerID], renew.msg.Options[optRequestedIP], renew.msg.Flags)
	}
	_, ops, _ := h.link.state()
	if slices.ContainsFunc(ops, func(s string) bool { return s == "del 192.168.0.23/24" }) {
		t.Errorf("a renewed lease's address was removed: %v", ops)
	}
}

// A server that goes silent: renew, rebind by broadcast, then expiry puts
// the fallback on before the leased address goes, and the lease file goes.
func TestExpiryFallsBack(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1
	h := start(t, srv, func(o *Options) { o.FallbackAfter = time.Hour })
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	srv.set(func(s *fakeServer) { s.silent = true })
	h.until(4*time.Second, "the expiry fallback", func() bool { return h.has(testLL) && !h.has("192.168.0.23/24") })
	if _, err := os.Stat(h.lease); !os.IsNotExist(err) {
		t.Errorf("lease file after expiry: %v", err)
	}
	rebind := false
	for _, s := range srv.sentMsgs() {
		if s.msg.Type() == MsgRequest && !s.msg.CIAddr.IsUnspecified() && s.to == nil {
			rebind = true
		}
	}
	if !rebind {
		t.Error("no broadcast rebind before the expiry")
	}
	_, ops, _ := h.link.state()
	if ia, id := slices.Index(ops, "add "+testLL), slices.Index(ops, "del 192.168.0.23/24"); ia < 0 || id < ia {
		t.Errorf("ops %v: the fallback must go on before the lease goes", ops)
	}
}

// A NAK on renew sends the client back to INIT: the fallback goes on
// before the refused address goes, and the new lease replaces the
// fallback.
func TestNakOnRenewRebinds(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 23), net.IPv4(192, 168, 0, 77)}
	h := start(t, srv, func(o *Options) { o.FallbackAfter = time.Hour })
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	srv.set(func(s *fakeServer) { s.nakRenew = true })
	h.until(4*time.Second, "the new lease", func() bool { return h.has("192.168.0.77/24") && !h.has("192.168.0.23/24") })
	h.until(2*time.Second, "the fallback removed", func() bool { return !h.has(testLL) })
}

// A lease file an earlier run left is asked for again; a different lease
// replaces its address (added first).
func TestInheritedLease(t *testing.T) {
	srv := newFakeServer()
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 99)}
	dir := t.TempDir()
	prev := filepath.Join(dir, "lease.json")
	old := &Lease{IP: net.IPv4(192, 168, 0, 50).To4(), Mask: net.CIDRMask(24, 32), Duration: time.Hour, Obtained: time.Now()}
	if err := WriteLeaseFile(prev, old); err != nil {
		t.Fatal(err)
	}
	link := &fakeLink{addrs: []string{"192.168.0.50/24"}, had: true}
	h := start(t, srv, func(o *Options) { o.LeaseFile = prev; o.Link = link; o.FallbackAfter = 100 * time.Millisecond })
	h.link = link
	h.until(2*time.Second, "the new lease", func() bool { return h.has("192.168.0.99/24") && !h.has("192.168.0.50/24") })
	if d := srv.sentMsgs()[0].msg; !d.IPOption(optRequestedIP).Equal(net.IPv4(192, 168, 0, 50)) {
		t.Errorf("first DISCOVER asks for %v, want the inherited address", d.IPOption(optRequestedIP))
	}
	if _, ops, _ := link.state(); slices.Contains(ops, "add "+testLL) {
		t.Errorf("fallback while the inherited address was on: %v", ops)
	}
}

// The Deco's kernel (promote_secondaries=0) drops a new lease in the
// old one's subnet with the old one's delete: bind puts it back, so the
// interface never ends up with only the old lease's absence (I1).
func TestNewLeaseInSubnetSurvivesOldDelete(t *testing.T) {
	srv := newFakeServer()
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 99)}
	prev := filepath.Join(t.TempDir(), "lease.json")
	old := &Lease{IP: net.IPv4(192, 168, 0, 50).To4(), Mask: net.CIDRMask(24, 32), Duration: time.Hour, Obtained: time.Now()}
	if err := WriteLeaseFile(prev, old); err != nil {
		t.Fatal(err)
	}
	link := &fakeLink{addrs: []string{"192.168.0.50/24"}, had: true, secondaries: true}
	h := start(t, srv, func(o *Options) { o.LeaseFile = prev; o.Link = link; o.FallbackAfter = time.Hour })
	h.link = link
	h.until(2*time.Second, "the new lease kept", func() bool { return h.has("192.168.0.99/24") && !h.has("192.168.0.50/24") })
	_, ops, empty := link.state()
	if i := slices.Index(ops, "del 192.168.0.50/24"); i < 0 || !slices.Contains(ops[i+1:], "add 192.168.0.99/24") {
		t.Errorf("ops %v: the new lease must go back on right after the old one's delete", ops)
	}
	// the instant between the kernel's drop and the re-add is the only
	// gap; it is the kernel's (promote_secondaries=0), which the agent
	// sets to 1 (promoteSecondaries), and it must be that one delete only
	if !slices.Equal(empty, []string{"del 192.168.0.50/24"}) {
		t.Errorf("no IPv4 after %v", empty)
	}
	link.mu.Lock()
	link.empty = nil
	link.mu.Unlock()
}

// netifd setting up lan again flushes br-lan's addresses and routes
// without making br-lan anew (a Deco at boot, rc.4 on Bedroom): the
// bound client puts its address and default route back within
// KeepEvery, not at T1 hours later; with the address on, it adds
// nothing.
func TestBoundAddressFlushedPutBack(t *testing.T) {
	srv := newFakeServer() // a long lease: T1 is far off
	h := start(t, srv, func(o *Options) { o.KeepEvery = 50 * time.Millisecond })
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	time.Sleep(200 * time.Millisecond) // a few keeps with the address on
	if strings.Contains(h.logs.String(), "had gone") {
		t.Fatalf("put back while on:\n%s", h.logs)
	}
	h.link.mu.Lock()
	h.link.addrs, h.link.route = nil, "" // netifd's flush, not the client's delete
	h.link.mu.Unlock()
	h.until(2*time.Second, "the address put back", func() bool { return h.has("192.168.0.23/24") })
	h.until(time.Second, "the default route put back", func() bool {
		h.link.mu.Lock()
		defer h.link.mu.Unlock()
		return h.link.route != ""
	})
	if !strings.Contains(h.logs.String(), "192.168.0.23/24 had gone from the interface: put back") {
		t.Errorf("no put back logged:\n%s", h.logs)
	}
	if n := len(srv.sentMsgs()); n > 2 {
		t.Errorf("%d DHCP messages: a put back needs none", n)
	}
}

// A lease file an earlier run left whose address is no longer on the
// interface (br-lan rebuilt by netifd, the agent restarted after the
// address went): the server acks the same address, and bind puts it back.
func TestInheritedLeaseRestored(t *testing.T) {
	srv := newFakeServer()
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 50)}
	prev := filepath.Join(t.TempDir(), "lease.json")
	old := &Lease{IP: net.IPv4(192, 168, 0, 50).To4(), Mask: net.CIDRMask(24, 32), Duration: time.Hour, Obtained: time.Now()}
	if err := WriteLeaseFile(prev, old); err != nil {
		t.Fatal(err)
	}
	h := start(t, srv, func(o *Options) { o.LeaseFile = prev; o.FallbackAfter = time.Hour })
	h.until(2*time.Second, "the inherited address back on", func() bool { return h.has("192.168.0.50/24") })
	if _, ops, _ := h.link.state(); !slices.Contains(ops, "add 192.168.0.50/24") {
		t.Errorf("ops %v", ops)
	}
	if !strings.Contains(h.logs.String(), "restored") {
		t.Errorf("no restore logged:\n%s", h.logs)
	}
}

// A renewed lease whose address someone removed while it was bound is put
// back at the renew; one still there is renewed quietly ("File exists").
func TestRenewRestoresAddress(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1 // T1 0.5 s
	h := start(t, srv, func(o *Options) { o.FallbackAfter = time.Hour })
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	h.until(3*time.Second, "a quiet renew", func() bool {
		_, ops, _ := h.link.state()
		return len(slices.DeleteFunc(ops, func(s string) bool { return s != "add 192.168.0.23/24" })) >= 2
	})
	if strings.Contains(h.logs.String(), "File exists") {
		t.Errorf("a renew logged the address already there:\n%s", h.logs)
	}
	h.link.mu.Lock()
	h.link.addrs = nil // gone under the client, not by its own DelAddr
	h.link.mu.Unlock()
	h.until(3*time.Second, "the address back at the renew", func() bool { return h.has("192.168.0.23/24") })
	if !strings.Contains(h.logs.String(), "restored") {
		t.Errorf("no restore logged:\n%s", h.logs)
	}
}

// The link-local address already on when the client starts (an earlier
// run's, the boot watchdog's) is taken as the client's own: no add retried
// every 5 s, and the lease takes it off.
func TestLinkLocalAlreadyOn(t *testing.T) {
	srv := newFakeServer()
	srv.silent = true
	link := &fakeLink{addrs: []string{testLL}, had: true}
	h := start(t, srv, func(o *Options) { o.Link = link; o.FallbackAfter = 50 * time.Millisecond })
	h.link = link
	h.until(2*time.Second, "the fallback tried", func() bool {
		_, ops, _ := link.state()
		return slices.Contains(ops, "add "+testLL)
	})
	time.Sleep(200 * time.Millisecond)
	if n := strings.Count(h.logs.String(), "(retried)"); n > 0 {
		t.Errorf("the add of the address already there retried %d times:\n%s", n, h.logs)
	}
	srv.set(func(s *fakeServer) { s.silent = false })
	h.until(2*time.Second, "the lease, the fallback off", func() bool { return h.has("192.168.0.23/24") && !h.has(testLL) })
}

// With no LinkLocal (udeco firmware: the agent's link-local guard owns the
// address) the client never adds or removes a 169.254 address, and a lost
// lease's address stays until a new lease replaces it (I1).
func TestNoLinkLocal(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1
	srv.offers = []net.IP{net.IPv4(192, 168, 0, 23), net.IPv4(192, 168, 0, 77)}
	h := start(t, srv, func(o *Options) { o.LinkLocal = ""; o.FallbackAfter = 50 * time.Millisecond })
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	srv.set(func(s *fakeServer) { s.nakRenew = true })
	h.until(4*time.Second, "the new lease", func() bool { return h.has("192.168.0.77/24") && !h.has("192.168.0.23/24") })
	_, ops, _ := h.link.state()
	if slices.ContainsFunc(ops, func(s string) bool { return strings.Contains(s, "169.254.") }) {
		t.Errorf("link-local touched with no LinkLocal: %v", ops)
	}
	if ia, id := slices.Index(ops, "add 192.168.0.77/24"), slices.Index(ops, "del 192.168.0.23/24"); ia < 0 || id < ia {
		t.Errorf("ops %v: the refused lease must stay until the new one is on", ops)
	}
}

// Addr reports a new lease before the old one goes, and no lease before a
// lost one's address goes: decosys never puts back an address the client
// is taking off (watch.go leaseBack).
func TestAddrReportedBeforeDelete(t *testing.T) {
	for _, ll := range []string{"", testLL} {
		srv := newFakeServer()
		srv.lease = 1
		srv.offers = []net.IP{net.IPv4(192, 168, 0, 23), net.IPv4(192, 168, 0, 77)}
		h := start(t, srv, func(o *Options) { o.LinkLocal = ll; o.FallbackAfter = 50 * time.Millisecond })
		h.until(2*time.Second, "the lease", func() bool {
			a, _ := h.c.Addr()
			return a == "192.168.0.23/24" && h.has("192.168.0.23/24")
		})
		var at []string // Addr at each delete of 192.168.0.23/24
		h.link.mu.Lock()
		h.link.onDel = func(cidr string) {
			if cidr == "192.168.0.23/24" {
				a, _ := h.c.Addr()
				at = append(at, a)
			}
		}
		h.link.mu.Unlock()
		srv.set(func(s *fakeServer) { s.nakRenew = true })
		h.until(4*time.Second, "the new lease", func() bool { return h.has("192.168.0.77/24") && !h.has("192.168.0.23/24") })
		h.link.mu.Lock()
		got := slices.Clone(at)
		h.link.mu.Unlock()
		if len(got) == 0 || slices.Contains(got, "192.168.0.23/24") {
			t.Errorf("LinkLocal %q: Addr at the old lease's delete %q, want another", ll, got)
		}
		if a, ok := h.c.Addr(); !ok || a != "192.168.0.77/24" {
			t.Errorf("LinkLocal %q: Addr %q", ll, a)
		}
	}
}

// With no LinkLocal, a lost lease's address that stays on br-lan is still
// known to the next run (the agent restarted, dhcpSupervise) though the
// lease file is gone: its first bind removes it once the new lease is on.
// Without that, a new lease in another subnet leaves both on br-lan, and
// the stale one can become the unit's address.
func TestNoLinkLocalHeldAcrossRuns(t *testing.T) {
	srv := newFakeServer()
	srv.lease = 1
	link := &fakeLink{}
	lease := filepath.Join(t.TempDir(), "lease.json")
	held := lease + ".held"
	h := start(t, srv, func(o *Options) {
		o.LinkLocal = ""
		o.Link = link
		o.LeaseFile = lease
		o.FallbackAfter = 50 * time.Millisecond
	})
	h.link = link
	h.until(2*time.Second, "the lease", func() bool { return h.has("192.168.0.23/24") })
	// the renew is refused and nothing else is offered (192.168.0.1 is
	// forbidden): the lease is lost and no new one comes in this run
	srv.set(func(s *fakeServer) { s.nakRenew = true; s.offers = []net.IP{net.IPv4(192, 168, 0, 1)} })
	h.until(4*time.Second, "the lease lost, its address held", func() bool {
		_, errL := os.Stat(lease)
		_, errH := os.Stat(held)
		return os.IsNotExist(errL) && errH == nil
	})
	if b, _ := os.ReadFile(held); strings.TrimSpace(string(b)) != "192.168.0.23/24" {
		t.Fatalf("held file %q", b)
	}
	if !h.has("192.168.0.23/24") {
		t.Fatal("the lost lease's address went with no fallback on (I1)")
	}
	h.cancel()
	err := <-h.done
	h.done <- err // for the cleanup

	srv2 := newFakeServer()
	srv2.offers = []net.IP{net.IPv4(192, 168, 1, 50)}
	h2 := start(t, srv2, func(o *Options) { o.LinkLocal = ""; o.Link = link; o.LeaseFile = lease; o.FallbackAfter = time.Hour })
	h2.link = link
	h2.until(2*time.Second, "the new lease, the held address gone", func() bool {
		return h2.has("192.168.1.50/24") && !h2.has("192.168.0.23/24")
	})
	_, ops, _ := link.state()
	if ia, id := slices.Index(ops, "add 192.168.1.50/24"), slices.Index(ops, "del 192.168.0.23/24"); ia < 0 || id < ia {
		t.Errorf("ops %v: the held address must stay until the new lease is on", ops)
	}
	h2.until(time.Second, "the held file removed", func() bool { _, err := os.Stat(held); return os.IsNotExist(err) })
	if d := srv2.sentMsgs()[0].msg; d.IPOption(optRequestedIP) != nil {
		t.Errorf("the held address was asked for again: %v", d.IPOption(optRequestedIP))
	}
}

// The boot watchdog's one-shot DHCP (deploy/rescue.sh) can write the held
// file while this client runs without a lease (kind=noaddr opens the
// rescue with the agent up): its address is on br-lan and nothing renews
// it. The client's next bind takes it over as it does at start: it stays
// when the server gives the same address and goes otherwise.
func TestHeldWrittenWhileRunning(t *testing.T) {
	for _, tc := range []struct {
		name  string
		offer net.IP
		gone  bool // the watchdog's address is removed
	}{
		{"another address", net.IPv4(192, 168, 1, 50), true},
		{"the same address", net.IPv4(192, 168, 1, 77), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const watchdog = "192.168.1.77/24"
			srv := newFakeServer()
			srv.silent = true
			srv.offers = []net.IP{tc.offer}
			h := start(t, srv, func(o *Options) { o.LinkLocal = ""; o.FallbackAfter = time.Hour })
			held := h.lease + HeldSuffix
			// the client runs (its start read no held file) and has no lease
			h.until(2*time.Second, "a DISCOVER", func() bool { return len(srv.sentMsgs()) > 0 })
			if err := h.link.AddAddr(context.Background(), watchdog); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(held, []byte(watchdog+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			srv.set(func(s *fakeServer) { s.silent = false })
			bound := (&Lease{IP: tc.offer.To4(), Mask: net.CIDRMask(24, 32)}).CIDR()
			h.until(2*time.Second, "the lease, the held file removed", func() bool {
				_, err := os.Stat(held)
				return h.has(bound) && os.IsNotExist(err)
			})
			if tc.gone {
				if h.has(watchdog) {
					t.Errorf("the watchdog's %s stays on br-lan next to %s, unowned", watchdog, bound)
				}
				_, ops, _ := h.link.state()
				if ia, id := slices.Index(ops, "add "+bound), slices.Index(ops, "del "+watchdog); ia < 0 || id < ia {
					t.Errorf("ops %v: the held address must stay until the new lease is on", ops)
				}
			} else if !h.has(watchdog) {
				t.Errorf("the leased %s was removed: held and leased are the same address", watchdog)
			}
		})
	}
}

func TestParseMarshalRoundTrip(t *testing.T) {
	m := &Message{Op: bootRequest, XID: 0xdeadbeef, Flags: flagBroadcast, CHAddr: testMAC}
	m.SetOption(optHostname, []byte("x"))
	m.SetOption(optMsgType, []byte{MsgDiscover})
	m.SetOption(optVendor, bytes.Repeat([]byte{7}, 300)) // split over two instances
	b := m.Marshal()
	if len(b) < minLen || b[headerLen+4] != optMsgType {
		t.Fatalf("len %d, first option %d: want >= %d and the message type first", len(b), b[headerLen+4], minLen)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.XID != m.XID || p.Flags != m.Flags || p.Type() != MsgDiscover || len(p.Options[optVendor]) != 300 ||
		!sameMAC(p.CHAddr, testMAC) || string(p.Options[optHostname]) != "x" {
		t.Errorf("round trip: %+v", p)
	}
	if _, err := Parse(b[:100]); err == nil {
		t.Error("a short message parses")
	}
	bad := slices.Clone(b)
	bad[headerLen] = 0
	if _, err := Parse(bad); err == nil {
		t.Error("no magic cookie parses")
	}
	trunc := slices.Clone(b[:headerLen+4])
	trunc = append(trunc, optHostname, 10, 'a')
	if _, err := Parse(trunc); err == nil {
		t.Error("a truncated option parses")
	}
}

func TestIPv4UDP(t *testing.T) {
	payload := []byte("hello dhcp")
	f := buildIPv4UDP(net.IPv4zero, net.IPv4bcast, ClientPort, ServerPort, payload)
	if csum(0, f[:ipHdrLen]) != 0 {
		t.Error("IPv4 header checksum does not verify")
	}
	// the UDP checksum verifies over the pseudo-header
	var ph uint32
	for i := 12; i < 20; i += 2 {
		ph += uint32(f[i])<<8 | uint32(f[i+1])
	}
	ph += 17 + uint32(len(f)-ipHdrLen)
	if csum(ph, f[ipHdrLen:]) != 0 {
		t.Error("UDP checksum does not verify")
	}
	// a reply to the client port parses back; one to another port does not
	r := buildIPv4UDP(net.IPv4(192, 168, 0, 1), net.IPv4bcast, ServerPort, ClientPort, payload)
	got, src, err := parseIPv4UDP(r, ClientPort)
	if err != nil || !bytes.Equal(got, payload) || !src.Equal(net.IPv4(192, 168, 0, 1)) {
		t.Errorf("parse: %q %v %v", got, src, err)
	}
	if _, _, err := parseIPv4UDP(f, ClientPort); err == nil {
		t.Error("a datagram to port 67 parses as the client's")
	}
	r[10] ^= 0xff
	if _, _, err := parseIPv4UDP(r, ClientPort); err == nil {
		t.Error("a bad header checksum parses")
	}
}

// IPLink runs ip(8) as the agent's runner would, and leaves a default
// route someone else set alone.
func TestIPLink(t *testing.T) {
	r := &recRunner{out: map[string]string{"ip -4 route show default": "default via 192.168.0.1 dev br-lan\n"}}
	l := IPLink{Run: r, Dev: "br-lan"}
	ctx := context.Background()
	l.AddAddr(ctx, "192.168.0.23/24")
	l.DelAddr(ctx, testLL)
	l.EnsureDefault(ctx, "192.168.0.254")
	want := []string{"ip addr add 192.168.0.23/24 brd + dev br-lan", "ip addr del " + testLL + " dev br-lan", "ip -4 route show default"}
	if !slices.Equal(r.calls, want) {
		t.Errorf("calls %q, want %q", r.calls, want)
	}
	r.out = nil
	r.calls = nil
	l.EnsureDefault(ctx, "192.168.0.1")
	if want := "ip route add default via 192.168.0.1 dev br-lan"; len(r.calls) != 2 || r.calls[1] != want {
		t.Errorf("calls %q, want the route added", r.calls)
	}
}

type recRunner struct {
	calls []string
	out   map[string]string
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	c := name
	for _, a := range args {
		c += " " + a
	}
	r.calls = append(r.calls, c)
	return []byte(r.out[c]), nil
}

// goneConn is a socket whose interface went away: every receive fails.
type goneConn struct{ fakeConn }

func (c *goneConn) Recv(time.Duration) ([]byte, error) { return nil, errors.New("network is down") }

// A socket that keeps failing ends Run with the error (its caller opens a
// new one: cmd/udeco-ap dhcpSupervise), instead of a client that runs on
// and never hears a reply again.
func TestRunEndsOnGoneSocket(t *testing.T) {
	gone := &goneConn{fakeConn{toServer: make(chan sent, 64), toClient: make(chan []byte, 64)}}
	h := start(t, newFakeServer(), func(o *Options) { o.Conn = gone })
	select {
	case err := <-h.done:
		if err == nil || !strings.Contains(err.Error(), "network is down") || !strings.Contains(err.Error(), fmt.Sprintf("%d times", maxRxErrs)) {
			t.Errorf("Run: %v", err)
		}
		h.done <- err // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on with a socket that is gone")
	}
}

// unhookedConn is a packet socket as the kernel leaves it when its
// interface is deleted: one receive fails (ENETDOWN, cleared once read),
// every later one only times out, and every send fails (the old ifindex).
type unhookedConn struct {
	fakeConn
	mu     sync.Mutex
	failed bool
}

func (c *unhookedConn) Send([]byte, net.IP, net.IP) error {
	return errors.New("sendto: no such device or address")
}

func (c *unhookedConn) Recv(d time.Duration) ([]byte, error) {
	c.mu.Lock()
	first := !c.failed
	c.failed = true
	c.mu.Unlock()
	if first {
		return nil, errors.New("network is down")
	}
	time.Sleep(d)
	return nil, ErrTimeout
}

// Run ends on sends that keep failing, though receives only time out after
// the first error: the run must not go on silently on a dead socket.
func TestRunEndsOnFailingSends(t *testing.T) {
	c := &unhookedConn{fakeConn: fakeConn{toServer: make(chan sent, 64), toClient: make(chan []byte, 64)}}
	h := start(t, newFakeServer(), func(o *Options) { o.Conn = c })
	select {
	case err := <-h.done:
		if err == nil || !strings.Contains(err.Error(), "send failed") || !strings.Contains(err.Error(), "no such device") {
			t.Errorf("Run: %v", err)
		}
		h.done <- err // for the cleanup
	case <-time.After(5 * time.Second):
		t.Fatal("Run went on with sends that all fail")
	}
}
