// SPDX-License-Identifier: GPL-2.0-or-later

package main

// Finding the controller (firmware-design.md §3.2-§3.4). Before each
// inform the agent picks the URL it goes to (informTarget):
//
//  1. the session's URL (State.InformURL), set by the controller's
//     setparam or a set-inform, and the URL the unit was adopted at;
//  2. DHCP option 43, UniFi sub-option 1 (the controller's IPv4 address),
//     from the lease the firmware's DHCP client writes to
//     /tmp/udeco/lease.json (discovery.LeaseInfo);
//  3. DNS: "unifi" through the lease's resolvers (none without a lease:
//     the system's resolver is never asked);
//  4. the source of the last L2 discovery request the unit answered (the
//     controller's discovery worker probes UDP 10001);
//  5. the config's inform_url: in a firmware build a name may stand there
//     (its default http://unifi:8080/inform), looked up as in 3.
//
// Sources 2-4 (and L2 discovery itself) run in firmware builds only
// (ctlfindFirmware, build tag udecofw; options.find.on in tests). A stock
// deployment informs its session's URL as before.
//
// Unadopted, the first source that has a URL is used and an unanswered one
// gives way to the next after findFailover informs in a row (round the
// list and back to the top); a new list (a lease, an answer, a sighting)
// starts at the top again. The payload's inform_url is the URL the inform
// goes to. Before adoption the factory key proves nothing (§3.4): pending
// informs go where the URL resolves to, as on a UniFi AP, and the
// adoption reply that arrives is the trust step (done from the UI). Its
// URL becomes the session's (unless the reply set one itself).
//
// Adopted, the session's URL is used while the controller answers. Only
// with the controller silent for reachWindow (controllerWindow: its host
// unreachable) does every other inform go to one of sources 2-5 whose host
// is not the session's, in turn. Such a URL becomes the session's only
// when its reply decodes with the device key (informCommit), exactly what
// pins the controller (ctlid.go controllerAuthenticated); a reply under
// any other key is refused before it is read (informOnce). I4 holds: an
// address alone, or a discovery request, never moves an adopted unit.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/discovery"
	"github.com/dtechterminal/udeco/internal/inform"
)

const (
	// informPort is UniFi's inform port, the port of a URL made from an
	// address (option 43, DNS, discovery).
	informPort = 8080
	// controllerName is the name a UniFi device looks up (source 3).
	controllerName = "unifi"
	// findFailover: unanswered informs in a row before an unadopted unit
	// tries the next source.
	findFailover = 3
)

var (
	// dnsEvery: a name's answer is kept this long; dnsRetry: a failed
	// lookup is tried again after this long (the last answer meanwhile);
	// dnsTimeout bounds one lookup (the loop goroutine waits on it).
	dnsEvery   = time.Minute
	dnsRetry   = 30 * time.Second
	dnsTimeout = 3 * time.Second
)

// informSrc names where an inform URL came from (the log, the event).
type informSrc string

const (
	srcSession informSrc = "session"
	srcDHCP    informSrc = "DHCP option 43"
	srcDNS     informSrc = "DNS " + controllerName
	srcL2      informSrc = "L2 discovery"
	srcConfig  informSrc = "config inform_url"
)

// informCand is one inform URL and its source.
type informCand struct {
	url string
	src informSrc
}

// lookupFunc resolves name to IPv4 addresses through servers (at least
// one).
type lookupFunc func(ctx context.Context, servers []net.IP, name string) ([]net.IP, error)

// findOptions are the resolution's edges (options.find).
type findOptions struct {
	// on: sources 2-4 and L2 discovery whatever the build (tests)
	on bool
	// port replaces informPort (tests: the fake controller's port)
	port int
	// lookup: DNS; nil = lookupVia
	lookup lookupFunc
	// listen opens the discovery socket; nil = discovery.Listen on br-lan,
	// on the unit only (root "/": a test never opens UDP 10001)
	listen func(ctx context.Context) (net.PacketConn, error)
	// sighting replaces the discovery service's last request (tests)
	sighting func() (discovery.Sighting, bool)
}

// discIdentity is the identity discovery announces (loop goroutine
// writes, the discovery goroutine reads) and the boot its uptime counts
// from.
type discIdentity struct {
	id   discovery.Identity
	boot time.Time
}

// ctlFind is the resolution's state (loop goroutine, except discID).
type ctlFind struct {
	cur     informCand   // where this inform goes
	list    []informCand // the unadopted list last built
	idx     int          // its entry in use
	fails   int          // unanswered informs in a row at list[idx]
	alt     int          // adopted, controller lost: the next alternative
	altTurn bool         // adopted, controller lost: this inform is an alternative's
	tried   map[string]bool
	noted   string // the last unadopted URL logged
	leaseOK bool   // the last lease read had an address (discovery's DHCP flags)
	dns     map[string]*dnsAnswer
	disc    *discovery.Service
	discID  atomic.Pointer[discIdentity]
}

type dnsAnswer struct {
	ips    []net.IP
	at     time.Time // the last lookup
	failed bool      // it failed (the answer is the one before)
}

// findOn: sources 2-4 and L2 discovery run (firmware builds; never on
// platform jio-mtk).
func (a *agent) findOn() bool { return !a.cfg.jio() && (ctlfindFirmware || a.o.find.on) }

func (a *agent) findPort() int {
	if a.o.find.port > 0 {
		return a.o.find.port
	}
	return informPort
}

// addrURL is the inform URL of a controller address.
func (a *agent) addrURL(ip net.IP) string {
	return "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(a.findPort())) + "/inform"
}

// checkConfigInformURL is the config's inform_url rule: device.CheckInformURL,
// and in a firmware build also a DNS name for the host (its default
// http://unifi:8080/inform). A name never reaches the POST unresolved
// while a source has an address (informTarget), and every URL the
// controller sends still has to be an IPv4 literal.
func checkConfigInformURL(s string) error {
	err := device.CheckInformURL(s)
	if err == nil || !ctlfindFirmware || nameInformURL(s) == "" {
		return err
	}
	return nil
}

// nameInformURL is the host of s when s is http://<DNS name>[:port]/path
// ("" otherwise): letters, digits and hyphens in labels of 1-63, not all
// digits and dots (an address is an address, not a name).
func nameInformURL(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.Opaque != "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return ""
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	h := strings.TrimSuffix(u.Hostname(), ".")
	if h == "" || len(h) > 253 || strings.Trim(h, "0123456789.") == "" {
		return ""
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return ""
			}
		}
	}
	return h
}

// withHost is s with its host replaced by ip (the port and path kept).
func withHost(s string, ip net.IP) string {
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(ip.String(), p)
	} else {
		u.Host = ip.String()
	}
	return u.String()
}

// lookupVia asks servers in turn (net's own resolver, so the search
// domains of resolv.conf apply as on a UniFi device).
func lookupVia(ctx context.Context, servers []net.IP, name string) ([]net.IP, error) {
	if len(servers) == 0 {
		return nil, errors.New("no resolver")
	}
	var n atomic.Uint32
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		s := servers[int(n.Add(1)-1)%len(servers)]
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort(s.String(), "53"))
	}}
	return r.LookupIP(ctx, "ip4", name)
}

// resolve is name's IPv4 addresses through the lease's servers, cached
// (dnsEvery, dnsRetry); none without servers.
func (a *agent) resolve(ctx context.Context, servers []net.IP, name string) []net.IP {
	if len(servers) == 0 {
		return nil
	}
	f := &a.find
	if f.dns == nil {
		f.dns = map[string]*dnsAnswer{}
	}
	d := f.dns[name]
	now := a.o.now()
	if d != nil && ((!d.failed && now.Sub(d.at) < dnsEvery) || (d.failed && now.Sub(d.at) < dnsRetry)) {
		return d.ips
	}
	if d == nil {
		d = &dnsAnswer{}
		f.dns[name] = d
	}
	lookup := a.o.find.lookup
	if lookup == nil {
		lookup = lookupVia
	}
	lctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	ips, err := lookup(lctx, servers, name)
	d.at = a.o.now()
	var v4 []net.IP
	for _, ip := range ips {
		if ip = ip.To4(); ip != nil && (ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast()) {
			v4 = append(v4, ip)
		}
	}
	if err != nil || len(v4) == 0 {
		d.failed = true // the answer before stays
		return d.ips
	}
	d.ips, d.failed = v4, false
	return v4
}

// lease is the DHCP client's lease (nil: none, or unreadable).
func (a *agent) lease() *discovery.LeaseInfo {
	l, err := discovery.ReadLease(a.dev(filepath.Join(a.o.runDir, discovery.LeaseFile)))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.logf("inform url: %v", err)
		}
		a.find.leaseOK = false
		return nil
	}
	a.find.leaseOK = len(l.Addresses()) > 0
	return l
}

// lastSighting is the last discovery request answered.
func (a *agent) lastSighting() (discovery.Sighting, bool) {
	if a.o.find.sighting != nil {
		return a.o.find.sighting()
	}
	if a.find.disc != nil {
		return a.find.disc.LastProbe()
	}
	return discovery.Sighting{}, false
}

// selfIP is the unit's own address (a source naming it is skipped).
func (a *agent) selfIP() net.IP {
	if a.prev == nil {
		return nil
	}
	return net.ParseIP(a.prev.IP).To4()
}

// sourceCands are sources 2-5 in order (loop goroutine), each URL once.
func (a *agent) sourceCands(ctx context.Context) []informCand {
	var out []informCand
	self := a.selfIP()
	add := func(u string, src informSrc) {
		if u == "" || device.CheckInformURL(u) != nil || slices.ContainsFunc(out, func(c informCand) bool { return c.url == u }) {
			return
		}
		if self != nil && net.ParseIP(inform.URLHost(u)).Equal(self) {
			return
		}
		out = append(out, informCand{u, src})
	}
	var servers []net.IP
	if l := a.lease(); l != nil {
		servers = l.Resolvers()
		for _, ip := range l.Controllers() {
			add(a.addrURL(ip), srcDHCP)
		}
	}
	for _, ip := range a.resolve(ctx, servers, controllerName) {
		add(a.addrURL(ip), srcDNS)
	}
	if s, ok := a.lastSighting(); ok {
		add(a.addrURL(s.IP), srcL2)
	}
	if device.CheckInformURL(a.cfg.InformURL) == nil {
		add(a.cfg.InformURL, srcConfig)
	} else if h := nameInformURL(a.cfg.InformURL); h != "" {
		for _, ip := range a.resolve(ctx, servers, h) {
			add(withHost(a.cfg.InformURL, ip), srcConfig)
		}
	}
	return out
}

// pendingCands is an unadopted unit's list: the session's URL first when
// a set-inform put one there (not the config's), then sources 2-5.
func (a *agent) pendingCands(ctx context.Context) []informCand {
	s := a.x.S.InformURL
	if s == a.cfg.InformURL || device.CheckInformURL(s) != nil {
		return a.sourceCands(ctx)
	}
	out := []informCand{{s, srcSession}}
	for _, c := range a.sourceCands(ctx) {
		if c.url != s {
			out = append(out, c)
		}
	}
	return out
}

// controllerLost: the adopted session's controller has not answered for
// reachWindow (its host is unreachable).
func (a *agent) controllerLost() bool {
	s, ok := a.silentFor()
	return ok && s >= a.reachWindow() && !a.controllerAnswered()
}

// informTarget is where this inform goes (loop goroutine, before the
// payload is built).
func (a *agent) informTarget(ctx context.Context) informCand {
	f, x := &a.find, a.x
	sess := informCand{x.S.InformURL, srcSession}
	if !a.findOn() {
		f.cur = sess
		return sess
	}
	defer a.updateDiscID()
	if x.S.Adopted {
		f.list, f.idx, f.fails = nil, 0, 0
		f.cur = sess
		if !a.controllerLost() {
			f.altTurn, f.tried = false, nil
			return sess
		}
		host := inform.URLHost(sess.url)
		var alts []informCand
		for _, c := range a.sourceCands(ctx) {
			if inform.URLHost(c.url) != host {
				alts = append(alts, c)
			}
		}
		if len(alts) == 0 {
			return sess
		}
		if f.altTurn = !f.altTurn; f.altTurn {
			f.cur = alts[f.alt%len(alts)]
			f.alt++
			if f.tried == nil {
				f.tried = map[string]bool{}
			}
			if !f.tried[f.cur.url] {
				f.tried[f.cur.url] = true
				a.logf("inform url: the controller at %s is silent: trying %s (%s); it is taken only if its reply decodes with the device key", sess.url, f.cur.url, f.cur.src)
			}
		}
		return f.cur
	}
	list := a.pendingCands(ctx)
	if len(list) == 0 {
		f.list, f.cur = nil, sess // nothing resolved: the session's own URL
		return sess
	}
	if !slices.Equal(list, f.list) {
		f.list, f.idx, f.fails = list, 0, 0
	}
	f.cur = f.list[f.idx]
	if f.cur.url != f.noted {
		f.noted = f.cur.url
		a.logf("inform url: %s (%s; unadopted, %d source(s): %s)", f.cur.url, f.cur.src, len(f.list), candList(f.list))
	}
	return f.cur
}

func candList(l []informCand) string {
	var s []string
	for _, c := range l {
		s = append(s, string(c.src)+" "+inform.URLHost(c.url))
	}
	return strings.Join(s, ", ")
}

// findDone counts an inform's answer (loop goroutine, after each inform):
// unadopted, findFailover unanswered ones in a row move to the next
// source.
func (a *agent) findDone(good bool) {
	f := &a.find
	if !a.findOn() || a.x == nil || a.x.S.Adopted || len(f.list) == 0 {
		return
	}
	if good {
		f.fails = 0
		return
	}
	if f.fails++; f.fails < findFailover || len(f.list) < 2 {
		return
	}
	was := f.list[f.idx]
	f.idx, f.fails = (f.idx+1)%len(f.list), 0
	a.logf("inform url: %s (%s) unanswered %d times: trying %s (%s)", was.url, was.src, findFailover, f.list[f.idx].url, f.list[f.idx].src)
}

// informCommit makes the URL an answered inform went to the session's
// (loop goroutine, after the reply was handled): the URL that adopted the
// unit (wasAdopted false, the factory key), or an adopted unit's
// alternative whose reply decoded with the device key (key: the key the
// inform was sealed with and the reply decoded with). Not when the reply
// set the URL itself (the session's URL is no longer before).
func (a *agent) informCommit(c informCand, key string, wasAdopted bool, before string) {
	x := a.x
	if c.url == x.S.InformURL || x.S.InformURL != before || !x.S.Adopted || device.CheckInformURL(c.url) != nil {
		return
	}
	if wasAdopted && (key == "" || strings.EqualFold(key, inform.DefaultKeyHex) || key != x.S.Key) {
		return
	}
	x.S.InformURL = c.url
	if err := x.S.Save(a.statePath); err != nil {
		a.logf("saving state: %v", err)
	}
	why := "the adoption reply came from it"
	if wasAdopted {
		why = "its reply decoded with the device key while " + inform.URLHost(before) + " was silent"
	}
	a.event(fmt.Sprintf("inform url: %s -> %s (%s; %s)", before, c.url, c.src, why))
	a.find.altTurn, a.find.tried = false, nil
}

// discFirmware is the long firmware string (TFirmware): the model, udeco,
// the version.
func discFirmware(model, version string) string { return model + ".udeco_" + version }

// updateDiscID refreshes what discovery announces (loop goroutine).
func (a *agent) updateDiscID() {
	x := a.x
	id := discovery.Identity{MAC: x.Dev.MAC, Hostname: x.Dev.Hostname, Platform: x.Dev.Model, Model: x.Dev.Model,
		Version: x.S.Version, Firmware: discFirmware(x.Dev.Model, x.S.Version),
		Default: !x.S.Adopted, Locating: x.S.Locating, DHCP: a.find.leaseOK, DHCPBound: a.find.leaseOK}
	if p := a.prev; p != nil {
		id.IP = net.ParseIP(p.IP).To4()
		if m := net.ParseIP(p.Netmask).To4(); m != nil {
			id.Netmask = net.IPMask(m)
		}
		if p.Hostname != "" {
			id.Hostname = p.Hostname
		}
	}
	a.find.discID.Store(&discIdentity{id: id, boot: x.Boot})
}

// startDiscovery runs L2 discovery (firmware builds; after setup).
func (a *agent) startDiscovery(ctx context.Context) {
	if !a.findOn() {
		return
	}
	listen := a.o.find.listen
	if listen == nil {
		if a.o.root != "/" {
			return // not the unit (a test): no socket on the host's LAN
		}
		listen = func(ctx context.Context) (net.PacketConn, error) { return discovery.Listen(ctx, ctlDev) }
	}
	conn, err := listen(ctx)
	if err != nil {
		a.logf("discovery: UDP %d: %v (no L2 discovery this run)", discovery.Port, err)
		return
	}
	a.updateDiscID()
	var targets func(discovery.Identity) []net.Addr // nil: br-lan's broadcast and the multicast group
	if a.o.root != "/" {
		// not the unit (a test): announcements go back to the test's own
		// socket, never to the host's LAN broadcast or multicast group
		self := conn.LocalAddr()
		targets = func(discovery.Identity) []net.Addr { return []net.Addr{self} }
	}
	a.find.disc = &discovery.Service{Conn: conn, Logf: a.logf, Targets: targets,
		Identity: func() (discovery.Identity, bool) {
			p := a.find.discID.Load()
			if p == nil {
				return discovery.Identity{}, false
			}
			id := p.id
			id.Uptime = time.Since(p.boot)
			return id, true
		}}
	a.logf("discovery: UDP %d: answering discovery requests, announcing every %s while unadopted", discovery.Port, discovery.DefaultEvery)
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		if err := a.find.disc.Run(ctx); err != nil {
			a.logf("discovery: %v (stopped)", err)
		}
	}()
}
