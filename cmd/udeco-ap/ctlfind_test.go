// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dtechterminal/udeco/internal/device"
	"github.com/dtechterminal/udeco/internal/discovery"
	"github.com/dtechterminal/udeco/internal/inform"
)

const (
	deadURL  = "http://10.9.9.9:8080/inform" // the config's: nothing answers there
	dhcpIP   = "10.1.1.1"
	dnsIP    = "10.2.2.2"
	l2IP     = "10.3.3.3"
	liveIP   = "10.7.7.7" // routed to the fake controller (routePost)
	impostIP = "10.6.6.6"
)

func u(ip string) string { return "http://" + ip + ":8080/inform" }

func ips(l []net.IP) string {
	var s []string
	for _, ip := range l {
		s = append(s, ip.String())
	}
	return strings.Join(s, " ")
}

// fakeDNS answers names from a map and counts the lookups.
type fakeDNS struct {
	mu      sync.Mutex
	names   map[string][]string
	servers [][]net.IP
	n       int
}

func (d *fakeDNS) lookup(ctx context.Context, servers []net.IP, name string) ([]net.IP, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.n++
	d.servers = append(d.servers, servers)
	var out []net.IP
	for _, s := range d.names[name] {
		out = append(out, net.ParseIP(s))
	}
	if len(out) == 0 {
		return nil, errors.New("no such host")
	}
	return out, nil
}

func (d *fakeDNS) set(name string, ips ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.names == nil {
		d.names = map[string][]string{}
	}
	d.names[name] = ips
}

func (d *fakeDNS) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.n
}

// findEnv is a harness with the resolution on (as a firmware build), a
// fake DNS and a settable discovery sighting.
type findEnv struct {
	*harness
	dns *fakeDNS
	mu  sync.Mutex
	sig *discovery.Sighting
}

func (e *findEnv) sight(ip string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ip == "" {
		e.sig = nil
		return
	}
	e.sig = &discovery.Sighting{IP: net.ParseIP(ip).To4(), Version: 1, At: time.Now()}
}

func (e *findEnv) lease(t *testing.T, l *discovery.LeaseInfo) {
	t.Helper()
	p := filepath.Join(e.root, "tmp/udeco", discovery.LeaseFile)
	if l == nil {
		os.Remove(p)
		return
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := discovery.WriteLease(p, l); err != nil {
		t.Fatal(err)
	}
}

func opt43(ip string) []byte { return append([]byte{0x01, 0x04}, net.ParseIP(ip).To4()...) }

func newFindEnv(t *testing.T, mod func(*Config, *options)) *findEnv {
	e := &findEnv{dns: &fakeDNS{}}
	e.harness = newHarness(t, func(c *Config, o *options) {
		c.InformURL = deadURL
		o.find.on = true
		o.find.lookup = e.dns.lookup
		o.find.listen = func(ctx context.Context) (net.PacketConn, error) { return net.ListenPacket("udp4", "127.0.0.1:0") }
		o.find.sighting = func() (discovery.Sighting, bool) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.sig == nil {
				return discovery.Sighting{}, false
			}
			return *e.sig, true
		}
		if mod != nil {
			mod(c, o)
		}
	})
	return e
}

// session gives the agent a session without running it (unit tests of
// informTarget).
func (e *findEnv) session(adopted bool) {
	st := device.NewState(e.cfg.InformURL)
	if adopted {
		st.Key, st.Adopted = testKey, true
	}
	mac, _ := net.ParseMAC(unitMAC)
	e.a.x = &device.Session{S: st, Boot: time.Now().Add(-time.Hour), Dev: inform.Device{MAC: mac, Model: "UAL6", Hostname: "deco"}}
	e.a.prev = testSnapshot()
	e.a.markReachStart()
}

func target(t *testing.T, e *findEnv) informCand {
	t.Helper()
	e.a.find.dns = nil // no cache between the steps of a test
	return e.a.informTarget(context.Background())
}

// The priority order of firmware-design.md §3.3 for an unadopted unit:
// a set-inform's URL, DHCP option 43, DNS "unifi" through the lease's
// resolvers, the last discovery request, the config. Each source that
// goes away hands over to the next.
func TestInformTargetOrder(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(false)
	e.lease(t, &discovery.LeaseInfo{IP: []string{"192.168.0.205/24"}, DNS: []string{"192.168.0.53"}, Opt43: opt43(dhcpIP)})
	e.dns.set("unifi", dnsIP)
	e.sight(l2IP)

	steps := []struct {
		do   func()
		url  string
		src  informSrc
		list int
	}{
		{func() {}, u(dhcpIP), srcDHCP, 4},
		{func() { e.a.x.S.InformURL = u("10.4.4.4") }, u("10.4.4.4"), srcSession, 5}, // set-inform
		{func() { e.a.x.S.InformURL = e.cfg.InformURL }, u(dhcpIP), srcDHCP, 4},
		{func() { e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}}) }, u(dnsIP), srcDNS, 3},
		{func() { e.dns.set("unifi") }, u(l2IP), srcL2, 2},
		{func() { e.sight("") }, deadURL, srcConfig, 1},
	}
	for i, s := range steps {
		s.do()
		c := target(t, e)
		if c.url != s.url || c.src != s.src || len(e.a.find.list) != s.list {
			t.Fatalf("step %d: %+v, list %v; want %s (%s), %d", i, c, e.a.find.list, s.url, s.src, s.list)
		}
	}
	// DNS asked the lease's resolver; with no lease nothing is asked (the
	// system's resolver never)
	e.dns.mu.Lock()
	first := e.dns.servers[0]
	e.dns.mu.Unlock()
	if len(first) != 1 || first[0].String() != "192.168.0.53" {
		t.Errorf("first lookup via %v", first)
	}
	e.lease(t, nil)
	e.dns.set("unifi", dnsIP)
	n := e.dns.count()
	if c := target(t, e); c.src != srcConfig || e.dns.count() != n {
		t.Errorf("no lease: %+v, %d lookups", c, e.dns.count()-n)
	}
	if _, err := lookupVia(context.Background(), nil, "unifi"); err == nil {
		t.Error("lookupVia with no resolver")
	}
	// the payload reports the URL the inform goes to
	if !strings.Contains(e.logs.all(), "inform url: "+u(dhcpIP)+" (DHCP option 43; unadopted, 4 source(s)") {
		t.Errorf("log:\n%s", e.logs.all())
	}
}

// A source naming the unit itself, an invalid one, or one twice counts
// once or not at all.
func TestInformTargetSkips(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(false)
	e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}, Opt43: []byte{0x01, 0x08, 192, 168, 0, 205, 10, 1, 1, 1}}) // the unit's own address first
	e.dns.set("unifi", dhcpIP, "224.0.0.9")
	e.sight(dhcpIP)
	c := target(t, e)
	if c.url != u(dhcpIP) || len(e.a.find.list) != 2 || e.a.find.list[1].src != srcConfig {
		t.Fatalf("%+v %v", c, e.a.find.list)
	}
}

// Unanswered findFailover times in a row, a source gives way to the next;
// round the list; an answer keeps it.
func TestInformTargetFailover(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(false)
	e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}, Opt43: opt43(dhcpIP)})
	e.dns.set("unifi", dnsIP)
	var got []string
	for range 3*findFailover + 1 {
		c := target(t, e)
		got = append(got, inform.URLHost(c.url))
		e.a.findDone(false)
	}
	want := strings.Repeat(dhcpIP+" ", findFailover) + strings.Repeat(dnsIP+" ", findFailover) + strings.Repeat("10.9.9.9 ", findFailover) + dhcpIP
	if strings.Join(got, " ") != strings.TrimSpace(want) {
		t.Fatalf("%v\nwant %s", got, want)
	}
	// (the loop above left one failure at the first) one more, an answer,
	// two more: still the first
	for _, good := range []bool{false, true, false, false} {
		target(t, e)
		e.a.findDone(good)
	}
	if c := target(t, e); c.url != u(dhcpIP) {
		t.Fatalf("%+v", c)
	}
	// a new source starts the list at the top again
	e.a.findDone(false)
	e.a.findDone(false)
	e.a.findDone(false)
	if c := target(t, e); c.src != srcDNS {
		t.Fatalf("%+v", c)
	}
	e.sight(l2IP)
	if c := target(t, e); c.src != srcDHCP || len(e.a.find.list) != 4 {
		t.Fatalf("%+v %v", c, e.a.find.list)
	}
}

// The stock deployment (resolution off): the session's URL, and no
// lookup, lease read or discovery at all.
func TestInformTargetStock(t *testing.T) {
	e := newFindEnv(t, func(c *Config, o *options) { o.find.on = false })
	if ctlfindFirmware {
		t.Skip("a firmware build resolves whatever options.find.on says")
	}
	e.session(false)
	e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}, Opt43: opt43(dhcpIP)})
	e.dns.set("unifi", dnsIP)
	e.sight(l2IP)
	for range 5 {
		if c := target(t, e); c.url != deadURL || c.src != srcSession {
			t.Fatalf("%+v", c)
		}
		e.a.findDone(false)
	}
	if e.dns.count() != 0 || e.a.find.discID.Load() != nil {
		t.Fatalf("%d lookups", e.dns.count())
	}
	e.a.startDiscovery(context.Background())
	if e.a.find.disc != nil {
		t.Fatal("discovery started")
	}
}

// Adopted and the controller answering: the session's URL and nothing
// else, no lookup. Adopted and the controller silent for reachWindow:
// every other inform goes to another source whose host is not the
// session's.
func TestInformTargetAdopted(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(true)
	e.a.x.S.InformURL = u(l2IP)
	e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}, Opt43: opt43(dhcpIP)})
	e.dns.set("unifi", dnsIP)
	e.sight(l2IP) // the session's own host: never an alternative
	e.a.informAnswered()
	for range 4 {
		if c := target(t, e); c.url != u(l2IP) || c.src != srcSession {
			t.Fatalf("answering: %+v", c)
		}
	}
	if e.dns.count() != 0 {
		t.Fatal("a lookup while the controller answers")
	}
	e.a.o.reachWindow = -1 // the controller never counts as answering (reach.go)
	var got []string
	for range 6 {
		c := target(t, e)
		got = append(got, inform.URLHost(c.url))
	}
	want := []string{dhcpIP, l2IP, dnsIP, l2IP, "10.9.9.9", l2IP}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("%v, want %v", got, want)
	}
	// no failover list while adopted
	e.a.findDone(false)
	if e.a.find.list != nil {
		t.Fatal(e.a.find.list)
	}
}

// informCommit: an adopted unit takes another URL only when its reply
// decoded with the device key; the adoption reply's URL becomes the
// session's; a URL the reply set itself wins; nothing while unadopted.
func TestInformCommit(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(true)
	sess := e.a.x.S.InformURL
	alt := informCand{u(dhcpIP), srcDHCP}
	e.a.informCommit(alt, inform.DefaultKeyHex, true, sess)
	e.a.informCommit(alt, "", true, sess)
	e.a.informCommit(alt, "ffffffffffffffffffffffffffffffff", true, sess) // not the session's key
	if e.a.x.S.InformURL != sess {
		t.Fatalf("taken without the device key: %s", e.a.x.S.InformURL)
	}
	e.a.x.S.InformURL = u(liveIP) // the reply's setparam moved it
	e.a.informCommit(alt, testKey, true, sess)
	if e.a.x.S.InformURL != u(liveIP) {
		t.Fatal("the reply's own URL replaced")
	}
	e.a.x.S.InformURL = sess
	e.a.informCommit(alt, testKey, true, sess)
	if e.a.x.S.InformURL != u(dhcpIP) {
		t.Fatalf("not taken: %s", e.a.x.S.InformURL)
	}
	var st device.State
	b, _ := os.ReadFile(e.a.statePath)
	if json.Unmarshal(b, &st) != nil || st.InformURL != u(dhcpIP) {
		t.Fatalf("not saved: %s", b)
	}
	if n := countRingEvents(t, e.root, "inform url: "+sess+" -> "+u(dhcpIP)+" (DHCP option 43; its reply decoded with the device key"); n != 1 {
		t.Fatalf("%d events", n)
	}
	// unadopted: a URL is never fixed by a pending inform
	e.session(false)
	e.a.informCommit(alt, inform.DefaultKeyHex, false, deadURL)
	if e.a.x.S.InformURL != deadURL {
		t.Fatal("taken while unadopted")
	}
	// the reply that adopted the unit (the factory key)
	e.a.x.S.Adopted, e.a.x.S.Key = true, testKey
	e.a.informCommit(alt, inform.DefaultKeyHex, false, deadURL)
	if e.a.x.S.InformURL != u(dhcpIP) {
		t.Fatal("the adoption URL not taken")
	}
}

func TestConfigInformURL(t *testing.T) {
	for _, s := range []string{"http://unifi:8080/inform", "http://ctl.home.arpa/inform", "http://unifi./inform"} {
		if nameInformURL(s) == "" {
			t.Errorf("%s: not a name URL", s)
		}
		err := checkConfigInformURL(s)
		if ctlfindFirmware != (err == nil) {
			t.Errorf("%s: %v (firmware build %v)", s, err, ctlfindFirmware)
		}
	}
	for _, s := range []string{"", "https://unifi/inform", "http://u:p@unifi/inform", "http://unifi:/inform", "http://unifi:0/inform",
		"http://1.2.3/inform", "http://-x/inform", "http://a_b/inform", "http://[::1]/inform", "http://" + strings.Repeat("a", 64) + "/inform"} {
		if nameInformURL(s) != "" || checkConfigInformURL(s) == nil {
			t.Errorf("%s: taken", s)
		}
	}
	if err := checkConfigInformURL("http://192.168.0.1:8080/inform"); err != nil {
		t.Error(err)
	}
	if got := withHost("http://unifi:8443/x/inform", net.IPv4(10, 0, 0, 1)); got != "http://10.0.0.1:8443/x/inform" {
		t.Error(got)
	}
	if got := withHost("http://unifi/inform", net.IPv4(10, 0, 0, 1)); got != "http://10.0.0.1/inform" {
		t.Error(got)
	}
	want := ""
	if ctlfindFirmware {
		want = "http://unifi:8080/inform"
	}
	if c := defaultConfig(); c.InformURL != want {
		t.Errorf("default inform_url %q", c.InformURL)
	}
}

// A config whose inform_url is a name (a firmware build's default) is
// looked up through the lease's resolvers, the port and path kept.
func TestInformTargetConfigName(t *testing.T) {
	e := newFindEnv(t, nil)
	e.cfg.InformURL = "http://ctl.lan:8443/inform" // as a firmware build's config takes it
	e.session(false)
	e.lease(t, &discovery.LeaseInfo{DNS: []string{"192.168.0.53"}})
	e.dns.set("ctl.lan", "10.5.5.5")
	if c := target(t, e); c.url != "http://10.5.5.5:8443/inform" || c.src != srcConfig {
		t.Fatalf("%+v", c)
	}
	// nothing resolves: the session's URL as it is
	e.dns.set("ctl.lan")
	e.a.find.dns = nil
	if c := e.a.informTarget(context.Background()); c.url != e.cfg.InformURL {
		t.Fatalf("%+v", c)
	}
}

// Lookups are cached: dnsEvery for an answer, dnsRetry after a failure
// (the last answer meanwhile).
func TestResolveCache(t *testing.T) {
	now := time.Unix(10000, 0)
	e := newFindEnv(t, func(c *Config, o *options) { o.now = func() time.Time { return now } })
	e.session(false)
	e.dns.set("unifi", dnsIP)
	ctx := context.Background()
	dns := []net.IP{net.IPv4(192, 168, 0, 53)}
	r := func() string { return ips(e.a.resolve(ctx, dns, "unifi")) }
	if e.a.resolve(ctx, nil, "unifi") != nil || e.dns.count() != 0 {
		t.Fatal("asked with no resolver")
	}
	if got := r(); !strings.Contains(got, dnsIP) || e.dns.count() != 1 {
		t.Fatalf("%q %d", got, e.dns.count())
	}
	now = now.Add(dnsEvery - time.Second)
	r()
	if e.dns.count() != 1 {
		t.Fatal("not cached")
	}
	now = now.Add(2 * time.Second)
	e.dns.set("unifi")
	if got := r(); !strings.Contains(got, dnsIP) || e.dns.count() != 2 {
		t.Fatalf("a failure dropped the answer: %q %d", got, e.dns.count())
	}
	now = now.Add(dnsRetry - time.Second)
	r()
	if e.dns.count() != 2 {
		t.Fatal("retried early")
	}
	now = now.Add(2 * time.Second)
	e.dns.set("unifi", "10.8.8.8")
	if got := r(); !strings.Contains(got, "10.8.8.8") || e.dns.count() != 3 {
		t.Fatalf("%q %d", got, e.dns.count())
	}
}

// routePost sends informs for the hosts in live to the fake controller,
// answers the impostor's with a frame under the factory key, and refuses
// every other; it records where each went.
func routePost(e *findEnv, live map[string]bool) func() []string {
	var mu sync.Mutex
	var urls []string
	real := httpPoster(time.Second)
	e.a.o.post = func(ctx context.Context, url string, b []byte) (int, []byte, error) {
		mu.Lock()
		urls = append(urls, url)
		mu.Unlock()
		switch h := inform.URLHost(url); {
		case live[h]:
			return real(ctx, e.ctl.srv.URL+"/inform", b)
		case h == impostIP:
			mac, _ := net.ParseMAC(unitMAC)
			pkt, _ := inform.Encode(mac, inform.DefaultKeyHex, inform.CBC,
				[]byte(`{"_type":"setparam","mgmt_cfg":"inform_url=http://10.6.6.6:8080/inform\n"}`), nil)
			return 200, pkt, nil
		}
		return 0, nil, errors.New("connect: connection refused")
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), urls...)
	}
}

// End to end: an unadopted unit whose config URL is dead informs the
// controller DHCP option 43 names, the payload saying so, and is adopted
// there: the session keeps that URL.
func TestFindAdoptViaOption43(t *testing.T) {
	e := newFindEnv(t, nil)
	e.lease(t, &discovery.LeaseInfo{IP: []string{"192.168.0.205/24"}, Opt43: opt43(liveIP)})
	posted := routePost(e, map[string]bool{liveIP: true})
	e.ctl.queue(adoptReply)
	e.start()
	eventually(t, "adopted", func() bool { return e.ctl.count() >= 2 })
	e.stop()
	if p := posted(); p[0] != u(liveIP) {
		t.Fatalf("first inform to %v", p)
	}
	for _, p := range posted() {
		if p != u(liveIP) {
			t.Fatalf("an inform to %s: %v", p, posted())
		}
	}
	e.ctl.mu.Lock()
	first := e.ctl.informs[0]
	e.ctl.mu.Unlock()
	if first["inform_url"] != u(liveIP) || first["inform_ip"] != liveIP {
		t.Fatalf("payload inform_url %v inform_ip %v", first["inform_url"], first["inform_ip"])
	}
	var st device.State
	b, _ := os.ReadFile(e.a.statePath)
	if json.Unmarshal(b, &st) != nil || !st.Adopted || st.InformURL != u(liveIP) {
		t.Fatalf("state %s", b)
	}
	if n := countRingEvents(t, e.root, "inform url: "+deadURL+" -> "+u(liveIP)+" (DHCP option 43; the adoption reply came from it)"); n != 1 {
		t.Fatalf("%d events", n)
	}
	if e.a.find.disc == nil {
		t.Fatal("no discovery service")
	}
}

// End to end, I4: an adopted unit whose controller went silent tries the
// other sources; an impostor answering under the factory key changes
// nothing; the controller answering under the device key at its new
// address becomes the session's URL.
func TestFindAdoptedMovesOnlyWithDeviceKey(t *testing.T) {
	e := newFindEnv(t, func(c *Config, o *options) { o.reachWindow = -1 })
	st := device.NewState(deadURL)
	st.Key, st.Adopted, st.Model, st.RadioNames = testKey, true, "UAL6", radioNamesMediaTek
	b, _ := json.Marshal(st)
	if err := os.WriteFile(e.a.statePath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	e.ctl.mu.Lock()
	e.ctl.key = testKey
	e.ctl.mu.Unlock()
	e.sight(impostIP)
	posted := routePost(e, map[string]bool{liveIP: true})
	e.start()
	eventually(t, "the impostor tried", func() bool { return len(posted()) >= 1 })
	if p := posted()[0]; p != u(impostIP) {
		t.Fatalf("first inform to %s", p)
	}
	e.stop()
	if e.a.x.S.InformURL != deadURL || e.ctl.count() != 0 {
		t.Fatalf("moved by the impostor: %s", e.a.x.S.InformURL)
	}
	if !strings.Contains(e.logs.all(), "reply did not decode") {
		t.Errorf("log:\n%s", e.logs.all())
	}
	// the controller's new address, by DHCP
	a, err := newAgent(e.cfg, e.a.o)
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	posted = routePost(e, map[string]bool{liveIP: true})
	e.sight("")
	e.lease(t, &discovery.LeaseInfo{Opt43: opt43(liveIP)})
	e.start()
	moved := "inform url: " + deadURL + " -> " + u(liveIP) + " (DHCP option 43; its reply decoded with the device key while 10.9.9.9 was silent)"
	eventually(t, "the URL moved", func() bool { return countRingEvents(t, e.root, moved) == 1 })
	e.stop()
	if e.a.x.S.InformURL != u(liveIP) || posted()[0] != u(liveIP) {
		t.Fatalf("session %s, posts %v", e.a.x.S.InformURL, posted())
	}
	if n := countRingEvents(t, e.root, moved); n != 1 {
		t.Fatalf("%d events", n)
	}
}

// I4: an adopted unit whose controller went silent tries an alternative
// (here the source of the last discovery probe); one that answers with an
// empty HTTP 200 carries nothing under the device key, so it is no answer:
// the reach state every controller-loss decision reads stays silent.
func TestFindAdoptedEmptyReplyIsNoAnswer(t *testing.T) {
	e := newFindEnv(t, func(c *Config, o *options) { o.reachWindow = -1 })
	st := device.NewState(deadURL)
	st.Key, st.Adopted, st.Model, st.RadioNames = testKey, true, "UAL6", radioNamesMediaTek
	b, _ := json.Marshal(st)
	if err := os.WriteFile(e.a.statePath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	e.sight(impostIP)
	var mu sync.Mutex
	var urls []string
	e.a.o.post = func(_ context.Context, url string, _ []byte) (int, []byte, error) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, url)
		if inform.URLHost(url) == impostIP {
			return 200, nil, nil // an empty 200
		}
		return 0, nil, errors.New("connect: connection refused")
	}
	e.start()
	eventually(t, "the alternative tried", func() bool {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, u := range urls {
			if inform.URLHost(u) == impostIP {
				n++
			}
		}
		return n >= 1
	})
	e.stop()
	e.a.reach.mu.Lock()
	known := e.a.reach.known
	e.a.reach.mu.Unlock()
	if known {
		t.Error("an empty 200 from an alternative counted as the controller answering")
	}
	if e.a.x.S.InformURL != deadURL {
		t.Errorf("session moved to %s", e.a.x.S.InformURL)
	}
	if !strings.Contains(e.logs.all(), "an empty reply, nothing under the device key") {
		t.Errorf("log:\n%s", e.logs.all())
	}
}

// What discovery announces is the inform's identity.
func TestDiscoveryIdentity(t *testing.T) {
	e := newFindEnv(t, nil)
	e.session(false)
	e.a.x.S.Version = "6.6.77.15402"
	e.lease(t, &discovery.LeaseInfo{IP: []string{"192.168.0.205/24"}})
	target(t, e)
	p := e.a.find.discID.Load()
	if p == nil {
		t.Fatal("no identity")
	}
	id := p.id
	if id.MAC.String() != unitMAC || id.IP.String() != "192.168.0.205" || net.IP(id.Netmask).String() != "255.255.255.0" ||
		id.Hostname != "deco-205" || id.Platform != "UAL6" || id.Model != "UAL6" || id.Version != "6.6.77.15402" ||
		id.Firmware != "UAL6.udeco_6.6.77.15402" || !id.Default || !id.DHCP || !id.DHCPBound {
		t.Fatalf("%+v", id)
	}
	e.a.x.S.Adopted = true
	e.a.informAnswered()
	target(t, e)
	if e.a.find.discID.Load().id.Default {
		t.Fatal("adopted, still default")
	}
}
