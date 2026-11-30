// SPDX-License-Identifier: GPL-2.0-or-later

// Package dhcpc is udeco firmware's own DHCP client for br-lan (R20,
// docs/deco/firmware-design.md §3.1): it replaces TP-Link's smartipd on a
// unit that runs udeco firmware.
//
// It sets the leased address and nothing else the agent does not need:
// no DNS configuration (option 6 goes to the lease file only), no routes
// but, with Options.DefaultRoute, a default route via option 3 when the
// unit has none (the updater's downloads need one). The lease, with
// option 43 (the UniFi controller) and the DNS servers, is written to
// Options.LeaseFile for the inform URL resolution (internal/discovery),
// and the file is removed when the lease is gone.
//
// Never-brick rules (design I1):
//   - br-lan is never left without IPv4 by this client: a new address is
//     added before the one it replaces is deleted, and a lost lease puts
//     the link-local fallback on before the leased address goes; with no
//     fallback the address stays until a new lease replaces it, in a
//     later run too (the held file, Options.LeaseFile + ".held");
//   - with no lease FallbackAfter (60 s) after start or after a lost
//     lease, the link-local address (169.254.x.y/16 from the MAC, as
//     decosys's replacement address) goes on, and the client keeps asking;
//   - it never holds the gateway's or the controller's address (the same
//     rule as decosys watch.go: ForbiddenUnitAddr), nor an offer's own
//     router or server address: such an offer is ignored;
//   - stopping the client (ctx) leaves the address and the lease file as
//     they are, as a restarted agent finds them; nothing is released.
//
// The protocol is RFC 2131's client: DISCOVER/OFFER/REQUEST/ACK with the
// broadcast flag, renew by unicast at T1, rebind by broadcast at T2,
// expiry at the lease time, a NAK back to INIT. Options sent: client
// identifier (the MAC), hostname, vendor class (UniFi devices send
// "ubnt", which makes a UniFi gateway add option 43) and a parameter
// request list asking for option 43.
package dhcpc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dtechterminal/udeco/internal/atomicfile"
)

// Conn carries DHCP messages on one interface.
type Conn interface {
	// Send sends a DHCP message from the client port: broadcast from
	// 0.0.0.0 to 255.255.255.255 when to is nil, else unicast from src to
	// to:67.
	Send(msg []byte, src, to net.IP) error
	// Recv waits up to d for the next DHCP message to the client port. It
	// returns ErrTimeout when none came.
	Recv(d time.Duration) ([]byte, error)
	Close() error
}

// ErrTimeout is Conn.Recv's "nothing came".
var ErrTimeout = errors.New("dhcpc: timeout")

// Link changes the interface's addresses (and the default route).
type Link interface {
	AddAddr(ctx context.Context, cidr string) error
	DelAddr(ctx context.Context, cidr string) error
	// EnsureDefault adds a default route via gw when there is none.
	EnsureDefault(ctx context.Context, gw string) error
}

// Defaults.
const (
	DefaultFallbackAfter = 60 * time.Second
	DefaultRetry         = 4 * time.Second
	DefaultMaxRetry      = 32 * time.Second
	DefaultMinRenew      = 60 * time.Second // RFC 2131 §4.4.5
	// DefaultKeepEvery: how often a bound client checks that its address
	// is still on the interface (keep).
	DefaultKeepEvery = 10 * time.Second
	// VendorClassUniFi is option 60 as UniFi devices send it.
	VendorClassUniFi = "ubnt"
)

// Options configures a Client.
type Options struct {
	Dev         string           // the interface, for logs ("br-lan")
	MAC         net.HardwareAddr // the interface's MAC (chaddr, client id)
	Hostname    string           // option 12; "" none
	VendorClass string           // option 60; "" none
	Conn        Conn
	Link        Link
	// LeaseFile receives the lease as JSON at every bind and renew and is
	// removed when the lease is gone ("" none). See LeaseJSON.
	LeaseFile string
	// LinkLocal is the fallback CIDR ("" none: no fallback).
	LinkLocal string
	// FallbackAfter: no lease this long after start or after a lost
	// lease puts LinkLocal on (0: DefaultFallbackAfter).
	FallbackAfter time.Duration
	// Forbidden reports an address the unit must never hold (the
	// gateway's, the controller's). nil: only the built-in checks.
	Forbidden func(net.IP) bool
	// DefaultRoute adds a default route via option 3 when there is none.
	DefaultRoute bool
	// Retry, MaxRetry: the first and the longest retransmission wait;
	// MinRenew: the shortest wait between renew or rebind requests (0:
	// the defaults above; tests shorten them).
	Retry, MaxRetry, MinRenew time.Duration
	// KeepEvery: how often a bound lease's address is put back when it
	// has gone (0: DefaultKeepEvery).
	KeepEvery time.Duration
	Now       func() time.Time // nil: time.Now
	Logf      func(string, ...any)
	XID       func() uint32 // nil: random
}

// Lease is a bound lease.
type Lease struct {
	IP       net.IP
	Mask     net.IPMask
	Router   net.IP   // option 3's first address (nil none)
	DNS      []net.IP // option 6
	Opt43    []byte   // option 43's raw value (nil none)
	Server   net.IP   // option 54
	Duration time.Duration
	T1, T2   time.Duration
	Obtained time.Time // when the request that got it was sent
}

// CIDR is the address with its prefix ("192.168.0.23/24").
func (l *Lease) CIDR() string {
	ones, _ := l.Mask.Size()
	return fmt.Sprintf("%s/%d", l.IP, ones)
}

// Client is one interface's DHCP client.
type Client struct {
	o   Options
	cur *Lease // the lease whose address is on the interface (nil none)
	// addr: cur's CIDR ("" none), for Addr; set with cur (setCur)
	addr atomic.Pointer[string]
	ll   bool // LinkLocal is on (put there by this client)
	// lost: when the client last had no lease (start, a lost lease): the
	// fallback counts from here
	lost time.Time
	// rxErrs: receive errors in a row; txErrs: send errors in a row (a
	// receive timeout does not clear them); dead: why Run ends (the socket
	// is gone: maxRxErrs of either)
	rxErrs, txErrs int
	dead           error
}

// maxRxErrs: receive errors in a row, or send errors in a row, that end
// Run (a transient receive error clears with the next message or timeout,
// a send error with the next send that goes out). A packet socket whose
// interface was deleted fails one receive (ENETDOWN) and then only times
// out, while every send fails (ENXIO): the send count ends that run.
const maxRxErrs = 5

// New returns a client; Run starts it.
func New(o Options) *Client {
	if o.FallbackAfter <= 0 {
		o.FallbackAfter = DefaultFallbackAfter
	}
	if o.Retry <= 0 {
		o.Retry = DefaultRetry
	}
	if o.MaxRetry <= 0 {
		o.MaxRetry = DefaultMaxRetry
	}
	if o.MinRenew <= 0 {
		o.MinRenew = DefaultMinRenew
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.XID == nil {
		o.XID = rand.Uint32
	}
	if o.Dev == "" {
		o.Dev = "br-lan"
	}
	return &Client{o: o}
}

// Run keeps a lease on the interface until ctx ends (it returns ctx's
// error). A lease file an earlier run left (same boot: the file is on
// ramfs) counts as the address on the interface: the client asks for it
// again first, and a different new lease replaces it. The first bind adds
// it again should it have gone with the interface (bind). With no lease
// file, a lost lease's address an earlier run kept on the interface (the
// held file, unbind) counts as on it too, and is not asked for: the
// first bind removes it once the new lease is on.
func (c *Client) Run(ctx context.Context) error {
	c.lost = c.o.Now()
	var prefer net.IP
	if l := c.inherited(); l != nil {
		c.setCur(l)
		prefer = l.IP
		c.o.Logf("dhcpc: %s: %s from an earlier run; asking for it again", c.o.Dev, l.CIDR())
	} else if l := c.held(); l != nil {
		c.setCur(l)
		c.o.Logf("dhcpc: %s: %s, an earlier run's lost lease, stays on until a new lease replaces it", c.o.Dev, l.CIDR())
	} else {
		c.setCur(nil)
	}
	for {
		l, err := c.acquire(ctx, prefer)
		if err != nil {
			return err
		}
		for l != nil {
			c.bind(ctx, l)
			next, err := c.maintain(ctx, l)
			if err != nil {
				return err
			}
			l = next
		}
		c.unbind(ctx)
		prefer = nil
	}
}

func (c *Client) now() time.Time { return c.o.Now() }

// Addr is the CIDR of the address the client keeps on the interface: its
// lease, or a lost lease's that stays (unbind); "" none. ok is false
// until Run has read what an earlier run left (the client does not know
// yet). Other goroutines may call it. A new lease is reported once its
// address is added and before the old one is deleted (bind), so an
// address the client no longer reports is one it is taking off or took
// off: decosys, which puts back a lease the kernel dropped with an
// address it deleted (watch.go leaseBack), never puts back one the client
// left.
func (c *Client) Addr() (cidr string, ok bool) {
	if p := c.addr.Load(); p != nil {
		return *p, true
	}
	return "", false
}

// setCur makes l the current lease (nil none), for Addr too.
func (c *Client) setCur(l *Lease) {
	c.cur = l
	cidr := ""
	if l != nil {
		cidr = l.CIDR()
	}
	c.addr.Store(&cidr)
}

// forbidden: an address the unit must not hold, for a reply m offered.
func (c *Client) forbidden(ip net.IP, m *Message) string {
	v := ip.To4()
	switch {
	case v == nil || v.IsUnspecified() || v.IsLoopback() || v.IsMulticast() || v.Equal(net.IPv4bcast) || v.IsLinkLocalUnicast():
		return "not a unicast address"
	case m != nil && v.Equal(m.IPOption(optRouter)):
		return "the offer's own router address"
	case m != nil && v.Equal(m.IPOption(optServerID)):
		return "the DHCP server's own address"
	case c.o.Forbidden != nil && c.o.Forbidden(v):
		return "the gateway's or the controller's address"
	}
	return ""
}

func (c *Client) newMsg(typ byte, xid uint32, secs uint16) *Message {
	m := &Message{Op: bootRequest, XID: xid, Secs: secs, CHAddr: c.o.MAC}
	m.SetOption(optMsgType, []byte{typ})
	m.SetOption(optClientID, append([]byte{1}, c.o.MAC...))
	m.SetOption(optMaxSize, []byte{0x05, 0xdc}) // 1500
	if c.o.Hostname != "" {
		m.SetOption(optHostname, []byte(c.o.Hostname))
	}
	if c.o.VendorClass != "" {
		m.SetOption(optVendorClass, []byte(c.o.VendorClass))
	}
	m.SetOption(optParamList, []byte{optSubnetMask, optRouter, optDNS, optHostname, optVendor, optLeaseTime, optServerID, optT1, optT2})
	return m
}

// send sends m; maxRxErrs failures in a row end Run (c.dead), as receive
// errors do.
func (c *Client) send(m *Message, src, to net.IP) {
	err := c.o.Conn.Send(m.Marshal(), src, to)
	if err == nil {
		c.txErrs = 0
		return
	}
	c.txErrs++
	c.o.Logf("dhcpc: %s: sending %s: %v", c.o.Dev, typeName(m.Type()), err)
	if c.txErrs >= maxRxErrs && c.dead == nil {
		c.dead = fmt.Errorf("send failed %d times in a row: %w", c.txErrs, err)
	}
}

// addrExists reports an `ip addr add` error that says the address is
// already on the interface (RTNETLINK's "File exists"): the add's job is
// done.
func addrExists(err error) bool {
	return err != nil && strings.Contains(err.Error(), "File exists")
}

// wait reads replies for up to d until match accepts one (nil: none in
// time, or ctx ended). It puts the fallback on when its time comes.
func (c *Client) wait(ctx context.Context, d time.Duration, match func(*Message) bool) *Message {
	end := c.now().Add(d)
	for ctx.Err() == nil && c.dead == nil {
		c.fallback(ctx)
		left := end.Sub(c.now())
		if left <= 0 {
			return nil
		}
		b, err := c.o.Conn.Recv(min(left, 250*time.Millisecond))
		if errors.Is(err, ErrTimeout) {
			c.rxErrs = 0
			continue
		}
		if err != nil {
			// a transport error: no busy loop on it; one that keeps
			// coming is a socket that is gone (br-lan rebuilt under it),
			// and Run ends so that its caller opens a new one
			c.rxErrs++
			c.o.Logf("dhcpc: %s: receive: %v", c.o.Dev, err)
			if c.rxErrs >= maxRxErrs {
				c.dead = fmt.Errorf("receive failed %d times in a row: %w", c.rxErrs, err)
				return nil
			}
			c.sleep(ctx, min(left, time.Second))
			continue
		}
		c.rxErrs = 0
		m, err := Parse(b)
		if err != nil || m.Op != bootReply || !sameMAC(m.CHAddr, c.o.MAC) {
			continue
		}
		if match(m) {
			return m
		}
	}
	return nil
}

func sameMAC(a, b net.HardwareAddr) bool {
	return len(a) >= 6 && len(b) >= 6 && string(a[:6]) == string(b[:6])
}

func (c *Client) sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// fallback puts LinkLocal on once the client has been without a lease
// for FallbackAfter. One already there (an earlier run's, the boot
// watchdog's) is taken as this client's: bind removes it.
func (c *Client) fallback(ctx context.Context) {
	if c.ll || c.cur != nil || c.o.LinkLocal == "" || c.now().Sub(c.lost) < c.o.FallbackAfter {
		return
	}
	if err := c.o.Link.AddAddr(ctx, c.o.LinkLocal); err != nil && !addrExists(err) {
		c.o.Logf("dhcpc: %s: no lease after %s; adding %s: %v (retried)", c.o.Dev, c.o.FallbackAfter, c.o.LinkLocal, err)
		c.lost = c.now().Add(-c.o.FallbackAfter + 5*time.Second) // again in 5 s
		return
	}
	c.ll = true
	c.o.Logf("dhcpc: %s: no lease after %s: %s on (still asking for a lease)", c.o.Dev, c.o.FallbackAfter, c.o.LinkLocal)
}

// acquire runs INIT, SELECTING and REQUESTING until a lease is acked (or
// ctx ends). prefer is asked for in the DISCOVER (an earlier address).
func (c *Client) acquire(ctx context.Context, prefer net.IP) (*Lease, error) {
	retry := c.o.Retry
	began := c.now()
	backoff := func() { retry = min(retry*2, c.o.MaxRetry) }
	for ctx.Err() == nil {
		xid := c.o.XID()
		secs := uint16(min(c.now().Sub(began)/time.Second, 0xffff))
		disc := c.newMsg(MsgDiscover, xid, secs)
		disc.Flags = flagBroadcast
		if prefer != nil {
			disc.SetOption(optRequestedIP, ip4(prefer))
		}
		c.send(disc, nil, nil)
		offer := c.wait(ctx, retry, func(m *Message) bool {
			if m.XID != xid || m.Type() != MsgOffer || m.IPOption(optServerID) == nil {
				return false
			}
			if why := c.forbidden(m.YIAddr, m); why != "" {
				c.o.Logf("dhcpc: %s: offer of %s from %s ignored: %s", c.o.Dev, m.YIAddr, m.IPOption(optServerID), why)
				return false
			}
			return true
		})
		if c.dead != nil {
			return nil, c.dead
		}
		if offer == nil {
			backoff()
			continue
		}
		server := offer.IPOption(optServerID)
		req := c.newMsg(MsgRequest, xid, secs)
		req.Flags = flagBroadcast
		req.SetOption(optRequestedIP, ip4(offer.YIAddr))
		req.SetOption(optServerID, ip4(server))
		sent := c.now()
		c.send(req, nil, nil)
		ack := c.wait(ctx, retry, func(m *Message) bool {
			t := m.Type()
			return m.XID == xid && (t == MsgAck || t == MsgNak) && server.Equal(m.IPOption(optServerID))
		})
		if c.dead != nil {
			return nil, c.dead
		}
		switch {
		case ack == nil:
			backoff()
			continue
		case ack.Type() == MsgNak:
			c.o.Logf("dhcpc: %s: %s refused %s (NAK)", c.o.Dev, server, offer.YIAddr)
			prefer = nil
			continue
		}
		l, why := c.leaseFrom(ack, sent)
		if l == nil {
			c.o.Logf("dhcpc: %s: ACK from %s not taken: %s", c.o.Dev, server, why)
			backoff()
			continue
		}
		return l, nil
	}
	return nil, ctx.Err()
}

// leaseFrom builds the lease an ACK grants (nil and why when it is not
// one to take).
func (c *Client) leaseFrom(m *Message, sent time.Time) (*Lease, string) {
	if why := c.forbidden(m.YIAddr, m); why != "" {
		return nil, fmt.Sprintf("%s is %s", m.YIAddr, why)
	}
	l := &Lease{IP: m.YIAddr.To4(), Router: m.IPOption(optRouter), DNS: m.IPsOption(optDNS),
		Server: m.IPOption(optServerID), Obtained: sent}
	if v, ok := m.Options[optVendor]; ok {
		l.Opt43 = append([]byte{}, v...)
	}
	if v := m.Options[optSubnetMask]; len(v) == 4 {
		l.Mask = net.IPMask(append([]byte(nil), v...))
	}
	if ones, bits := l.Mask.Size(); bits != 32 || ones < 8 || ones > 30 {
		l.Mask = l.IP.DefaultMask()
		if l.Mask == nil {
			return nil, "no usable subnet mask"
		}
	}
	secs, ok := m.U32Option(optLeaseTime)
	if !ok || secs == 0 {
		return nil, "no lease time"
	}
	// an infinite lease (0xffffffff) is renewed daily all the same
	l.Duration = time.Duration(min(secs, 7*86400)) * time.Second
	l.T1, l.T2 = l.Duration/2, l.Duration*7/8
	if v, ok := m.U32Option(optT1); ok {
		l.T1 = time.Duration(v) * time.Second
	}
	if v, ok := m.U32Option(optT2); ok {
		l.T2 = time.Duration(v) * time.Second
	}
	if !(0 < l.T1 && l.T1 < l.T2 && l.T2 < l.Duration) {
		l.T1, l.T2 = l.Duration/2, l.Duration*7/8
	}
	return l, ""
}

// maintain holds a bound lease: renew at T1, rebind at T2. It returns the
// renewed lease, or nil when the lease is gone (NAK, expiry, a forbidden
// address).
func (c *Client) maintain(ctx context.Context, l *Lease) (*Lease, error) {
	for {
		left := l.Obtained.Add(l.T1).Sub(c.now())
		if left <= 0 {
			break
		}
		d := min(left, c.keepEvery())
		if !c.sleep(ctx, d) {
			return nil, ctx.Err()
		}
		if d == left {
			break // T1: the renew puts the address back (bind)
		}
		c.keep(ctx, l)
	}
	xid := c.o.XID()
	for _, ph := range []struct {
		name  string
		until time.Time
		to    net.IP
	}{{"renew", l.Obtained.Add(l.T2), l.Server}, {"rebind", l.Obtained.Add(l.Duration), nil}} {
		for ctx.Err() == nil {
			left := ph.until.Sub(c.now())
			if left <= 0 {
				break
			}
			req := c.newMsg(MsgRequest, xid, 0)
			req.CIAddr = l.IP
			sent := c.now()
			c.send(req, l.IP, ph.to)
			m := c.wait(ctx, min(max(left/2, c.o.MinRenew), left), func(m *Message) bool {
				t := m.Type()
				return m.XID == xid && (t == MsgAck || t == MsgNak)
			})
			if c.dead != nil {
				// the address stays: a new run asks for it again
				return nil, c.dead
			}
			switch {
			case m == nil:
				continue
			case m.Type() == MsgNak:
				c.o.Logf("dhcpc: %s: %s: NAK from %s: the lease on %s is gone", c.o.Dev, ph.name, m.IPOption(optServerID), l.IP)
				return nil, nil
			}
			n, why := c.leaseFrom(m, sent)
			if n == nil {
				c.o.Logf("dhcpc: %s: %s: ACK not taken (%s): the lease on %s is given up", c.o.Dev, ph.name, why, l.IP)
				return nil, nil
			}
			return n, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	c.o.Logf("dhcpc: %s: the lease on %s expired (no renew or rebind answered)", c.o.Dev, l.IP)
	return nil, nil
}

func (c *Client) keepEvery() time.Duration {
	if c.o.KeepEvery > 0 {
		return c.o.KeepEvery
	}
	return DefaultKeepEvery
}

// keep puts a bound lease's address back when it has gone from the
// interface between renews, with the default route (asked for) that went
// with it. netifd flushes br-lan's addresses each time it sets up lan
// again without making br-lan anew (seen on a Deco at boot, as TP-Link's
// daemons switch to RE mode: three setups in 30 s after the bind), and
// nothing else would put the lease back before T1, hours away: the unit
// sat on its link-local address with a lease it thought it held. "File
// exists" is the usual answer and is quiet.
func (c *Client) keep(ctx context.Context, l *Lease) {
	err := c.o.Link.AddAddr(ctx, l.CIDR())
	switch {
	case addrExists(err):
		return
	case err != nil:
		c.o.Logf("dhcpc: %s: putting back %s: %v", c.o.Dev, l.CIDR(), err)
		return
	}
	c.o.Logf("dhcpc: %s: %s had gone from the interface: put back (lease from %s)", c.o.Dev, l.CIDR(), l.Server)
	if c.o.DefaultRoute && l.Router != nil {
		if err := c.o.Link.EnsureDefault(ctx, l.Router.String()); err != nil {
			c.o.Logf("dhcpc: %s: default route via %s: %v", c.o.Dev, l.Router, err)
		}
	}
}

// bind puts l's address on the interface (before the one it replaces
// goes), the default route when asked, and writes the lease file. The
// address is added at every bind and renew, the same lease too: an
// inherited lease (Run) or a renewed one whose address went (br-lan
// rebuilt under it, someone's `ip addr del`) is put back; "File exists"
// is the usual answer and is quiet.
func (c *Client) bind(ctx context.Context, l *Lease) {
	old := c.cur
	changed := old == nil || old.CIDR() != l.CIDR()
	err := c.o.Link.AddAddr(ctx, l.CIDR())
	switch {
	case err != nil && !addrExists(err):
		c.o.Logf("dhcpc: %s: adding %s: %v", c.o.Dev, l.CIDR(), err)
	case err == nil && !changed:
		c.o.Logf("dhcpc: %s: %s was not on the interface: restored (lease from %s)", c.o.Dev, l.CIDR(), l.Server)
	}
	// l is the lease (Addr) before old goes
	c.setCur(l)
	if changed {
		if old != nil {
			if err := c.delKeeping(ctx, old.CIDR(), l); err != nil {
				c.o.Logf("dhcpc: %s: removing the old lease %s: %v", c.o.Dev, old.CIDR(), err)
			}
		}
		c.o.Logf("dhcpc: %s: bound %s from %s (lease %s, router %v, option 43 %s)", c.o.Dev, l.CIDR(), l.Server, l.Duration, l.Router, hex.EncodeToString(l.Opt43))
	}
	if c.ll {
		// "Cannot assign requested address": someone else took it off
		err := c.o.Link.DelAddr(ctx, c.o.LinkLocal)
		if err != nil && !strings.Contains(err.Error(), "Cannot assign requested address") {
			c.o.Logf("dhcpc: %s: removing the fallback %s: %v", c.o.Dev, c.o.LinkLocal, err)
		} else {
			c.ll = false
		}
	}
	if c.o.DefaultRoute && l.Router != nil {
		if err := c.o.Link.EnsureDefault(ctx, l.Router.String()); err != nil {
			c.o.Logf("dhcpc: %s: default route via %s: %v", c.o.Dev, l.Router, err)
		}
	}
	if c.o.LeaseFile != "" {
		if err := WriteLeaseFile(c.o.LeaseFile, l); err != nil {
			c.o.Logf("dhcpc: %s: %v", c.o.Dev, err)
		}
	}
	// a held address (unbind) is old, removed above, or this lease's; one
	// that is neither was written while this run had no lease, or over
	// unbind's (the boot watchdog's one-shot DHCP, heldFile): nothing
	// renews it and nothing would record it once the file goes
	if h := c.held(); h != nil && h.CIDR() != l.CIDR() && (old == nil || h.CIDR() != old.CIDR()) {
		if err := c.delKeeping(ctx, h.CIDR(), l); err != nil {
			c.o.Logf("dhcpc: %s: removing the held %s: %v", c.o.Dev, h.CIDR(), err)
		} else {
			c.o.Logf("dhcpc: %s: removed the held %s (bound %s)", c.o.Dev, h.CIDR(), l.CIDR())
		}
	}
	c.dropHeld()
}

// delKeeping deletes gone and keeps the lease l on the interface. An
// address in gone's network with gone's mask is the kernel's secondary
// of it, and with promote_secondaries=0 (the Deco's default; the agent
// sets 1, but a br-lan netifd made anew starts at 0 until the next run)
// the delete takes it too: l goes straight back on, so the interface is
// not left without its lease until the next renew (I1).
func (c *Client) delKeeping(ctx context.Context, gone string, l *Lease) error {
	err := c.o.Link.DelAddr(ctx, gone)
	if err != nil || !sameSubnet(gone, l.CIDR()) {
		return err
	}
	switch aerr := c.o.Link.AddAddr(ctx, l.CIDR()); {
	case aerr == nil:
		c.o.Logf("dhcpc: %s: %s went with %s as its secondary: put back", c.o.Dev, l.CIDR(), gone)
	case !addrExists(aerr):
		c.o.Logf("dhcpc: %s: putting back %s (gone with %s): %v", c.o.Dev, l.CIDR(), gone, aerr)
	}
	return nil
}

// sameSubnet: CIDRs a and b have the same network and mask length, the
// kernel's test for holding the later one as a secondary of the earlier.
func sameSubnet(a, b string) bool {
	_, na, err := net.ParseCIDR(a)
	if err != nil {
		return false
	}
	_, nb, err := net.ParseCIDR(b)
	if err != nil {
		return false
	}
	return na.String() == nb.String()
}

// unbind gives up the current lease: the fallback goes on first, then
// the address and the lease file go. With no fallback address on, the
// leased address stays until a new lease replaces it: the interface
// keeps an IPv4 (I1). Its CIDR is then written to the held file
// (heldFile), so that a later run, which finds no lease file, still
// knows the address and its first bind removes it: without it, a run
// that ends before a new lease (an agent restart, dhcpSupervise) leaves
// the lost lease's address on br-lan for good, next to the new one.
func (c *Client) unbind(ctx context.Context) {
	c.lost = c.now()
	if c.cur == nil {
		return
	}
	if c.o.LinkLocal != "" && !c.ll {
		if err := c.o.Link.AddAddr(ctx, c.o.LinkLocal); err != nil && !addrExists(err) {
			c.o.Logf("dhcpc: %s: adding the fallback %s: %v", c.o.Dev, c.o.LinkLocal, err)
		} else {
			c.ll = true
			c.o.Logf("dhcpc: %s: lease lost: %s on (still asking for a lease)", c.o.Dev, c.o.LinkLocal)
		}
	}
	if !c.ll && c.heldFile() != "" {
		// before the lease file goes: a run that ends in between finds
		// one or the other
		if err := atomicfile.Write(c.heldFile(), c.heldFile()+".tmp", []byte(c.cur.CIDR()+"\n"), 0o644); err != nil {
			c.o.Logf("dhcpc: %s: held address file %s: %v", c.o.Dev, c.heldFile(), err)
		}
	}
	if c.o.LeaseFile != "" {
		if err := os.Remove(c.o.LeaseFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.o.Logf("dhcpc: %s: %v", c.o.Dev, err)
		}
	}
	if !c.ll {
		c.o.Logf("dhcpc: %s: %s stays on until a new lease replaces it (no fallback address on)", c.o.Dev, c.cur.CIDR())
		return
	}
	// no lease (Addr) before the address goes
	old := c.cur
	c.setCur(nil)
	if err := c.o.Link.DelAddr(ctx, old.CIDR()); err != nil {
		c.o.Logf("dhcpc: %s: removing %s: %v", c.o.Dev, old.CIDR(), err)
	}
}

// inherited is the lease an earlier run of this boot left in the lease
// file (nil none or unreadable).
func (c *Client) inherited() *Lease {
	if c.o.LeaseFile == "" {
		return nil
	}
	l, err := ReadLeaseFile(c.o.LeaseFile)
	if err != nil {
		return nil
	}
	return l
}

// HeldSuffix names the held file: the lease file's name with it.
const HeldSuffix = ".held"

// heldFile is where a lost lease's address that stayed on the interface
// is recorded (unbind): the lease file's name with HeldSuffix ("" none).
// It holds the CIDR alone; nothing else reads it, and it is no lease:
// discovery ignores it. On udeco firmware the boot watchdog's one-shot
// DHCP (deploy/rescue.sh's udhcpc script) writes it too, when no lease
// file is there: this client then takes that address over, at start or,
// when the file comes while it runs without a lease, at its next bind.
func (c *Client) heldFile() string {
	if c.o.LeaseFile == "" {
		return ""
	}
	return c.o.LeaseFile + HeldSuffix
}

// held is the address an earlier run of this boot kept on the interface
// after its lease was lost (nil none or unreadable): a lease with only
// the address, for bind to remove once a new lease is on.
func (c *Client) held() *Lease {
	if c.heldFile() == "" {
		return nil
	}
	b, err := os.ReadFile(c.heldFile())
	if err != nil {
		return nil
	}
	ip, n, err := net.ParseCIDR(strings.TrimSpace(string(b)))
	if err != nil || ip.To4() == nil {
		return nil
	}
	return &Lease{IP: ip.To4(), Mask: n.Mask}
}

// dropHeld removes the held file: the address it named is gone or is
// the bound lease's.
func (c *Client) dropHeld() {
	if c.heldFile() == "" {
		return
	}
	if err := os.Remove(c.heldFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		c.o.Logf("dhcpc: %s: %v", c.o.Dev, err)
	}
}

// LeaseJSON is the lease file. ip, router, dns and opt43 (base64) are
// what internal/discovery's LeaseInfo reads; opt43_hex, lease_s and
// obtained complete it for people and scripts:
//
//	{"ip":["192.168.0.23/24"],"router":["192.168.0.1"],"dns":["192.168.0.1"],
//	 "opt43":"AQTAqAAB","opt43_hex":"0104c0a80001","lease_s":86400,
//	 "obtained":"2026-11-30T10:00:00Z","server":"192.168.0.1"}
type LeaseJSON struct {
	IP       []string `json:"ip"`
	Router   []string `json:"router"`
	DNS      []string `json:"dns"`
	Opt43    []byte   `json:"opt43,omitempty"`
	Opt43Hex string   `json:"opt43_hex"`
	LeaseS   int64    `json:"lease_s"`
	Obtained string   `json:"obtained"`
	Server   string   `json:"server,omitempty"`
}

// WriteLeaseFile writes l to path whole (atomically).
func WriteLeaseFile(path string, l *Lease) error {
	j := LeaseJSON{IP: []string{l.CIDR()}, Router: []string{}, DNS: []string{}, Opt43: l.Opt43,
		Opt43Hex: hex.EncodeToString(l.Opt43), LeaseS: int64(l.Duration / time.Second),
		Obtained: l.Obtained.UTC().Format(time.RFC3339)}
	if l.Router != nil {
		j.Router = append(j.Router, l.Router.String())
	}
	for _, d := range l.DNS {
		j.DNS = append(j.DNS, d.String())
	}
	if l.Server != nil {
		j.Server = l.Server.String()
	}
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(path, path+".tmp", append(b, '\n'), 0o644); err != nil {
		return fmt.Errorf("lease file %s: %w", path, err)
	}
	return nil
}

// ReadLeaseFile reads a lease file back (the address, mask, router,
// server and times; enough for a restarted client).
func ReadLeaseFile(path string) (*Lease, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var j LeaseJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return nil, err
	}
	if len(j.IP) == 0 {
		return nil, errors.New("no address")
	}
	ip, n, err := net.ParseCIDR(j.IP[0])
	if err != nil || ip.To4() == nil {
		return nil, fmt.Errorf("address %q", j.IP[0])
	}
	l := &Lease{IP: ip.To4(), Mask: n.Mask, Opt43: j.Opt43, Duration: time.Duration(j.LeaseS) * time.Second}
	if len(j.Router) > 0 {
		l.Router = net.ParseIP(j.Router[0]).To4()
	}
	l.Server = net.ParseIP(j.Server).To4()
	l.Obtained, _ = time.Parse(time.RFC3339, j.Obtained)
	return l, nil
}

func typeName(t byte) string {
	switch t {
	case MsgDiscover:
		return "DISCOVER"
	case MsgOffer:
		return "OFFER"
	case MsgRequest:
		return "REQUEST"
	case MsgAck:
		return "ACK"
	case MsgNak:
		return "NAK"
	case MsgDecline:
		return "DECLINE"
	case MsgRelease:
		return "RELEASE"
	}
	return fmt.Sprintf("type %d", t)
}
