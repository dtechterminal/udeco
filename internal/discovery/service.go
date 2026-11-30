// SPDX-License-Identifier: GPL-2.0-or-later

package discovery

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultEvery is the announcement period while unadopted (design §3.2).
const DefaultEvery = 10 * time.Second

// MulticastGroup is where a factory-default device announces (the
// unofficial UniFi guide); the announcement also goes to br-lan's
// broadcast address.
var MulticastGroup = net.IPv4(233, 89, 188, 1)

// Reply limits: the discovery reply is larger than the probe (a 4-byte
// request, a ~150-byte answer: the amplification Ireland's NCSC warns of
// for an exposed port), so replies go only to LAN sources (Accept) and
// at most replyBurst at once, refilled at replyRate per second.
const (
	replyBurst = 10
	replyRate  = 5
)

// Sighting is the last discovery request the unit answered: the
// controller's L2 discovery worker probes the LAN on UDP 10001 and the
// devices answer to its source (UniFi's adoption help, design §3.3 item 4).
type Sighting struct {
	IP      net.IP
	Version byte
	At      time.Time
}

// Service answers discovery requests at any time and announces the unit
// every Every while it is unadopted (Identity().Default).
type Service struct {
	// Conn is the socket on UDP Port (Listen); Run closes it.
	Conn net.PacketConn
	// Identity is the unit's identity now (ok false: not known yet,
	// nothing is sent).
	Identity func() (Identity, bool)
	// Every is the announcement period; 0 = DefaultEvery.
	Every time.Duration
	// Targets are where an announcement goes; nil = AnnounceTargets.
	Targets func(Identity) []net.Addr
	// Accept says whether a request from src is answered (and counts as a
	// sighting); nil = LANSource.
	Accept func(src net.IP, id Identity) bool
	Logf   func(string, ...any)
	Now    func() time.Time

	seq   atomic.Uint32
	mu    sync.Mutex
	last  *Sighting
	toks  float64
	tokAt time.Time
	noted string // the last send error logged
}

// LastProbe is the last request answered (ok false: none this run).
func (s *Service) LastProbe() (Sighting, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return Sighting{}, false
	}
	return *s.last, true
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) logf(f string, args ...any) {
	if s.Logf != nil {
		s.Logf(f, args...)
	}
}

// AnnounceTargets: the directed broadcast of the unit's subnet (255.255.255.255
// with none), and MulticastGroup.
func AnnounceTargets(id Identity) []net.Addr {
	bc := net.IPv4bcast
	if ip, m := id.IP.To4(), id.Netmask; ip != nil && len(m) == net.IPv4len && !ip.IsLinkLocalUnicast() {
		b := make(net.IP, net.IPv4len)
		for i := range b {
			b[i] = ip[i] | ^m[i]
		}
		bc = b
	}
	return []net.Addr{&net.UDPAddr{IP: bc, Port: Port}, &net.UDPAddr{IP: MulticastGroup, Port: Port}}
}

// LANSource: a request is answered when it comes from the unit's own
// subnet or IPv4 link-local, never from the unit itself; with no address
// yet, from any private or link-local source.
func LANSource(src net.IP, id Identity) bool {
	src = src.To4()
	if src == nil || src.IsUnspecified() || src.IsLoopback() || src.IsMulticast() || src.Equal(net.IPv4bcast) {
		return false
	}
	ip := id.IP.To4()
	if ip != nil && src.Equal(ip) {
		return false
	}
	if src.IsLinkLocalUnicast() {
		return true
	}
	if ip != nil && len(id.Netmask) == net.IPv4len && !ip.IsLinkLocalUnicast() {
		return (&net.IPNet{IP: ip.Mask(id.Netmask), Mask: id.Netmask}).Contains(src)
	}
	return src.IsPrivate()
}

// take spends one reply token (the rate limit above).
func (s *Service) take() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.tokAt.IsZero() {
		s.toks = replyBurst
	} else if d := now.Sub(s.tokAt); d > 0 {
		s.toks = min(replyBurst, s.toks+d.Seconds()*replyRate)
	}
	s.tokAt = now
	if s.toks < 1 {
		return false
	}
	s.toks--
	return true
}

func (s *Service) send(b []byte, to net.Addr) {
	_, err := s.Conn.WriteTo(b, to)
	e := ""
	if err != nil {
		e = err.Error()
	}
	s.mu.Lock()
	changed := e != s.noted
	s.noted = e
	s.mu.Unlock()
	if changed && e != "" {
		s.logf("discovery: sending to %s: %v", to, err)
	}
}

// Handle answers one received frame from src (Run's reader; tests).
func (s *Service) Handle(b []byte, src net.Addr) {
	ua, ok := src.(*net.UDPAddr)
	if !ok {
		return
	}
	p, err := Parse(b)
	if err != nil || !p.IsProbe() {
		return // another device's announcement or reply, or noise
	}
	id, ok := s.Identity()
	if !ok || !id.Valid() {
		return
	}
	accept := s.Accept
	if accept == nil {
		accept = LANSource
	}
	if !accept(ua.IP, id) || !s.take() {
		return
	}
	out, err := Reply(p, id, s.seq.Add(1))
	if err != nil {
		return
	}
	s.mu.Lock()
	s.last = &Sighting{IP: append(net.IP(nil), ua.IP.To4()...), Version: p.Version, At: s.now()}
	s.mu.Unlock()
	s.send(out, ua)
}

// Announce sends one announcement when the unit is unadopted (Run's
// ticker; tests).
func (s *Service) Announce() {
	id, ok := s.Identity()
	if !ok || !id.Valid() || !id.Default {
		return
	}
	out, err := Announcement(id, s.seq.Add(1))
	if err != nil {
		return
	}
	targets := s.Targets
	if targets == nil {
		targets = AnnounceTargets
	}
	for _, to := range targets(id) {
		s.send(out, to)
	}
}

// Run serves until ctx ends, then closes Conn.
func (s *Service) Run(ctx context.Context) error {
	every := s.Every
	if every <= 0 {
		every = DefaultEvery
	}
	stop := context.AfterFunc(ctx, func() { s.Conn.Close() })
	defer stop()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, src, err := s.Conn.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					done <- nil
					return
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				done <- err
				return
			}
			s.Handle(buf[:n], src)
		}
	}()
	t := time.NewTicker(every)
	defer t.Stop()
	s.Announce()
	for {
		select {
		case <-ctx.Done():
			s.Conn.Close()
			<-done
			return nil
		case err := <-done:
			s.Conn.Close()
			return err
		case <-t.C:
			s.Announce()
		}
	}
}
