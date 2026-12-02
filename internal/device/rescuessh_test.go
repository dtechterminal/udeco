// SPDX-License-Identifier: GPL-2.0-or-later

package device

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func rescueKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// startRescue is a rescue server on loopback with keys, its shell /bin/sh.
func startRescue(t *testing.T, keys ...ssh.PublicKey) (*RescueSSH, *logBufT) {
	t.Helper()
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf,
		Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir(), AuthTimeout: 5 * time.Second}}
	r.SetKeys(keys)
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r, lb
}

type logBufT struct {
	mu    sync.Mutex
	lines []string
}

func (l *logBufT) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(f, a...))
}

func (l *logBufT) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func rescueDial(addr net.Addr, user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{User: user, Auth: auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
}

// Passwords and keyboard-interactive are refused whatever is typed (the
// server offers neither: its only method is publickey), and a key that is
// not one of the owner's logs nobody in.
func TestRescueSSHRefuses(t *testing.T) {
	owner, stranger := rescueKey(t), rescueKey(t)
	r, lb := startRescue(t, owner.PublicKey())
	for name, auth := range map[string]ssh.AuthMethod{
		"password":       ssh.Password("root"),
		"empty password": ssh.Password(""),
		"keyboard-interactive": ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) {
			return []string{"root"}, nil
		}),
		"unknown key": ssh.PublicKeys(stranger),
	} {
		for _, user := range []string{"root", "admin"} {
			if c, err := rescueDial(r.Addr(), user, auth); err == nil {
				c.Close()
				t.Errorf("%s as %s: logged in", name, user)
			}
		}
	}
	// "none" is refused too (no NoClientAuth)
	if c, err := rescueDial(r.Addr(), "root"); err == nil {
		c.Close()
		t.Error("no authentication: logged in")
	}
	if !strings.Contains(lb.text(), "is not a rescue key") {
		t.Errorf("log has no refused key:\n%s", lb.text())
	}
}

// One of the owner's keys logs in, as any user name, and gets root's
// shell; a key taken out of the set ends its session at once.
func TestRescueSSHKeyLogin(t *testing.T) {
	owner, other := rescueKey(t), rescueKey(t)
	r, lb := startRescue(t, owner.PublicKey(), other.PublicKey())
	// a client that offers a stranger's key first, then the owner's
	c, err := rescueDial(r.Addr(), "ankur", ssh.PublicKeys(rescueKey(t), owner))
	if err != nil {
		t.Fatalf("owner's key refused: %v\n%s", err, lb.text())
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.CombinedOutput("echo rescue-ok $USER")
	if err != nil || strings.TrimSpace(string(out)) != "rescue-ok root" {
		t.Fatalf("command: %q %v", out, err)
	}
	if !strings.Contains(lb.text(), `rescue ssh: login user="ankur" from 127.0.0.1 with key `+ssh.FingerprintSHA256(owner.PublicKey())) {
		t.Errorf("no login line:\n%s", lb.text())
	}
	// the other key stays, the owner's goes: its connection ends
	r.SetKeys([]ssh.PublicKey{other.PublicKey()})
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a removed key's connection stayed open")
	}
	if c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("a removed key still logs in")
	}
	c3, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(other))
	if err != nil {
		t.Fatalf("the remaining key: %v", err)
	}
	c3.Close()
}

// No key: nothing could log in, so there is no listener at all.
func TestRescueSSHNoKeysNoListener(t *testing.T) {
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: func(string, ...any) {}}
	if err := r.Start(); err == nil || r.Addr() != nil {
		r.Close()
		t.Fatalf("started with no keys: %v", err)
	}
	r.SetKeys(nil)
	if err := r.Start(); err == nil || r.Addr() != nil {
		r.Close()
		t.Fatal("started with an empty key set")
	}
}

// Closed (Admit false): a new connection is closed before the handshake;
// a session already open stays.
func TestRescueSSHAdmit(t *testing.T) {
	owner := rescueKey(t)
	var open atomic.Bool
	open.Store(true)
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf, Admit: open.Load,
		Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir()}}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	open.Store(false)
	if c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("logged in while closed")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatalf("the open session was cut: %v", err)
	}
	if out, err := s.CombinedOutput("echo still"); err != nil || strings.TrimSpace(string(out)) != "still" {
		t.Errorf("open session: %q %v", out, err)
	}
	if !strings.Contains(lb.text(), "the rescue is closed") {
		t.Errorf("no refusal line:\n%s", lb.text())
	}
}

// Close ends the listener alone: an open session goes on, and Idle is
// closed once it ended (cmd/udeco-ap -rescue-sshd's drain).
func TestRescueSSHIdle(t *testing.T) {
	owner := rescueKey(t)
	r, _ := startRescue(t, owner.PublicKey())
	select {
	case <-r.Idle():
	default:
		t.Fatal("Idle not closed with no connection")
	}
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	addr := r.Addr()
	r.Close()
	if c2, err := rescueDial(addr, "root", ssh.PublicKeys(owner)); err == nil {
		c2.Close()
		t.Error("a login after Close")
	}
	idle := r.Idle()
	if n := r.Open(); n != 1 {
		t.Errorf("Open %d, want 1", n)
	}
	if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("the open session was cut by Close: %v", err)
	}
	select {
	case <-idle:
		t.Fatal("Idle closed with a session open")
	default:
	}
	c.Close()
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		t.Fatal("Idle not closed after the last session ended")
	}
	if n := r.Open(); n != 0 {
		t.Errorf("Open %d, want 0", n)
	}
}

// Connections that never log in cannot fill the server: with every slot
// taken, one not logged in is closed for the new one (the draw fixed to
// the first: the oldest), so the owner's key still gets in. Logged-in
// sessions are never closed for a new connection: with every slot logged
// in, a new one is refused.
func TestRescueSSHPreLoginEvicted(t *testing.T) {
	owner := rescueKey(t)
	lb := &logBufT{}
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf,
		Site:  SiteOptions{Shell: "/bin/sh", Home: t.TempDir(), MaxConns: 2, AuthTimeout: 30 * time.Second},
		randN: func(int) int { return 0 }}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// two silent connections (under the per-source cap) take both slots
	var silent []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", r.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.Open() != 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := r.Open(); n != 2 {
		t.Fatalf("Open %d, want 2 silent connections", n)
	}
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("the owner was kept out by connections that never logged in: %v\n%s", err, lb.text())
	}
	defer c.Close()
	if !strings.Contains(lb.text(), "every slot taken: a connection from 127.0.0.1 that had not logged in") {
		t.Errorf("no eviction line:\n%s", lb.text())
	}
	// the oldest silent connection was the one closed
	silent[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := silent[0].Read(make([]byte, 512)); err != nil {
		t.Fatalf("the oldest silent connection: %v", err) // the server's version line first
	}
	if _, err := io.ReadAll(silent[0]); err != nil {
		t.Errorf("the oldest silent connection was not closed: %v", err)
	}
	// a second owner session takes the other silent one's slot; then
	// every slot is logged in and a third is refused
	c2, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatalf("second session: %v", err)
	}
	defer c2.Close()
	// the client's handshake ends at the server's auth success, a moment
	// before the server takes c2 out of pending: until then c2 is still
	// "not logged in" and c3 would evict it (seen on CI)
	for r.LoggedIn() != 2 && time.Now().Before(deadline.Add(5*time.Second)) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := r.LoggedIn(); n != 2 {
		t.Fatalf("LoggedIn %d, want 2", n)
	}
	if c3, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner)); err == nil {
		c3.Close()
		t.Error("a logged-in session was closed for a new connection")
	}
	for _, c := range []*ssh.Client{c, c2} {
		if _, _, err := c.SendRequest("keepalive@openssh.com", true, nil); err != nil {
			t.Errorf("a logged-in session was cut: %v", err)
		}
	}
	// EndSessions ends them all, the listener stays
	r.EndSessions("test")
	for _, c := range []*ssh.Client{c, c2} {
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a session outlived EndSessions")
		}
	}
	if r.Addr() == nil {
		t.Error("EndSessions closed the listener")
	}
}

// With every slot taken, the connection a new one replaces comes from the
// source holding the most not logged in, the new one counted; sources
// holding as many are drawn, and a draw that falls on the new one's source
// with nothing else of its own refuses it. Logged-in connections are never
// drawn.
func TestRescueSSHEvictChoice(t *testing.T) {
	type conn struct{ net.Conn }
	full := func(draw int, held ...string) (*RescueSSH, map[net.Conn]string) {
		r := &RescueSSH{Site: SiteOptions{MaxConns: len(held)}, randN: func(n int) int { return draw % n }}
		r.init()
		r.ln = &srcListener{}
		src := map[net.Conn]string{}
		for _, h := range held {
			c := &conn{}
			if reason, old, _ := r.admit(h, c); reason != "" || old != nil {
				t.Fatalf("filling: %q %v", reason, old)
			}
			src[c] = h
		}
		return r, src
	}
	for _, tc := range []struct {
		held []string
		from string
		draw int
		want string // the evicted one's source; "": refused
	}{
		{[]string{"a", "a", "b"}, "c", 0, "a"},            // a holds the most
		{[]string{"a", "a", "b"}, "c", 1, "a"},            // a's other one
		{[]string{"b", "a", "a"}, "b", 0, "a"},            // a 2, b 1+1: a drawn of the two
		{[]string{"b", "a", "a"}, "b", 1, "b"},            // b's own one
		{[]string{"a", "b", "c"}, "a", 2, "a"},            // a 1+1 outnumbers b and c
		{[]string{"a", "b", "o"}, "c", 1, "b"},            // all hold one: drawn among a, b, c, o
		{[]string{"a", "b", "o"}, "c", 2, ""},             // drawn c: refused
		{[]string{"a", "b", "o"}, "c", 3, "o"},            // drawn o
		{[]string{"a", "a", "a", "o"}, "fe80::1", 7, "a"}, // never the lone o while a holds more
	} {
		r, src := full(tc.draw, tc.held...)
		reason, old, _ := r.admit(tc.from, &conn{})
		got := src[old]
		if tc.want == "" && (reason == "" || old != nil) || tc.want != "" && (reason != "" || got != tc.want) {
			t.Errorf("%v + %s, draw %d: %q evicted %q, want %q", tc.held, tc.from, tc.draw, reason, got, tc.want)
		}
		if old != nil && (!r.dropped[old] || r.pending[old] != (pendingConn{})) {
			t.Errorf("%v + %s: the evicted one not dropped", tc.held, tc.from)
		}
	}
	// a logged-in connection is never drawn: none not logged in, refused
	r, src := full(0, "a", "b")
	for c, h := range src {
		r.loggedIn(h, c)
	}
	if reason, old, _ := r.admit("c", &conn{}); reason != "too many connections" || old != nil {
		t.Errorf("all logged in: %q %v", reason, old)
	}
}

// srcListener gives each connection it accepts the source its dialer named
// (dialFrom), so that a loopback test sees several hosts.
type srcListener struct {
	net.Listener
	mu  sync.Mutex
	got *sync.Cond
	src map[string]net.Addr // the dialer's own address: the source it stands for
}

func newSrcListener(ln net.Listener) *srcListener {
	l := &srcListener{Listener: ln, src: map[string]net.Addr{}}
	l.got = sync.NewCond(&l.mu)
	return l
}

func (l *srcListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	k := c.RemoteAddr().String()
	for l.src[k] == nil {
		l.got.Wait()
	}
	a := l.src[k]
	delete(l.src, k)
	return &srcConn{Conn: c, src: a}, nil
}

// dialFrom connects as if from host (an IP, with %zone if link-local).
func (l *srcListener) dialFrom(host string) (net.Conn, error) {
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		return nil, err
	}
	ip, zone, _ := strings.Cut(host, "%")
	l.mu.Lock()
	l.src[c.LocalAddr().String()] = &net.TCPAddr{IP: net.ParseIP(ip), Zone: zone, Port: c.LocalAddr().(*net.TCPAddr).Port}
	l.got.Broadcast()
	l.mu.Unlock()
	return c, nil
}

type srcConn struct {
	net.Conn
	src net.Addr
}

func (c *srcConn) RemoteAddr() net.Addr { return c.src }

// A host that reconnects each dropped connection at once, from its IPv4
// and its link-local address, while the owner's key login is in progress:
// it evicts its own connections, never the owner's handshake. The owner's
// client holds its login until the host was let in many times over
// (oldest-first eviction closed the owner's within four).
func TestRescueSSHEvictionReconnectLoop(t *testing.T) {
	const (
		ownerSrc = "192.0.2.1"
		v4Src    = "192.0.2.7"
		llSrc    = "fe80::7%br-lan"
	)
	for _, tc := range []struct {
		name   string
		v4, ll int // the attacker's connections from each of its addresses
	}{{"3+1", 3, 1}, {"2+2", 2, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			owner := rescueKey(t)
			lb := &logBufT{}
			var sl *srcListener
			r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(t.TempDir(), "k.pem"), Logf: lb.logf,
				Site: SiteOptions{Shell: "/bin/sh", Home: t.TempDir(), MaxConns: 4, AuthTimeout: 30 * time.Second},
				listen: func(network, addr string) (net.Listener, error) {
					ln, err := net.Listen(network, addr)
					if err != nil {
						return nil, err
					}
					sl = newSrcListener(ln)
					return sl, nil
				},
				randN: mrand.New(mrand.NewPCG(1, 2)).IntN, // admit's goroutine alone draws
			}
			r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
			if err := r.Start(); err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			var (
				admitted atomic.Int64
				tick     = make(chan struct{}, 1)
				mu       sync.Mutex
				stop     bool
				conns    = map[net.Conn]bool{}
				wg       sync.WaitGroup
				first    sync.WaitGroup
			)
			attack := func(src string) {
				defer wg.Done()
				firstDone := false
				for {
					c, err := sl.dialFrom(src)
					if err != nil {
						return
					}
					mu.Lock()
					if stop {
						mu.Unlock()
						c.Close()
						return
					}
					conns[c] = true
					mu.Unlock()
					// the server's version line: let in; nothing: refused
					if n, _ := c.Read(make([]byte, 1)); n > 0 {
						if !firstDone {
							firstDone = true
							first.Done()
						}
						admitted.Add(1)
						select {
						case tick <- struct{}{}:
						default:
						}
						io.Copy(io.Discard, c) // until it is closed for another
					}
					c.Close()
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
				}
			}
			for i := range tc.v4 + tc.ll {
				src := v4Src
				if i >= tc.v4 {
					src = llSrc
				}
				wg.Add(1)
				first.Add(1)
				go attack(src)
			}
			defer func() {
				mu.Lock()
				stop = true
				for c := range conns {
					c.Close()
				}
				mu.Unlock()
				wg.Wait()
			}()
			first.Wait() // every slot taken
			if n := r.Open(); n != 4 {
				t.Fatalf("Open %d, want the attacker's 4", n)
			}

			oc, err := sl.dialFrom(ownerSrc)
			if err != nil {
				t.Fatal(err)
			}
			defer oc.Close()
			cfg := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.PublicKeys(owner)},
				HostKeyCallback: func(string, net.Addr, ssh.PublicKey) error {
					// the owner is let in, its login under way: hold it while
					// the attacker reconnects
					want := admitted.Load() + 20
					timeout := time.After(10 * time.Second)
					for admitted.Load() < want {
						select {
						case <-tick:
						case <-timeout:
							return fmt.Errorf("the attacker was let in %d times, want %d", admitted.Load(), want)
						}
					}
					return nil
				}}
			sc, chans, reqs, err := ssh.NewClientConn(oc, "rescue", cfg)
			if err != nil {
				t.Fatalf("the owner's login: %v\n%s", err, lb.text())
			}
			c := ssh.NewClient(sc, chans, reqs)
			defer c.Close()
			s, err := c.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if out, err := s.CombinedOutput("echo in"); err != nil || strings.TrimSpace(string(out)) != "in" {
				t.Errorf("command: %q %v", out, err)
			}
			if l := lb.text(); strings.Contains(l, "a connection from "+ownerSrc) || !strings.Contains(l, "every slot taken") {
				t.Errorf("evictions:\n%s", l)
			}
		})
	}
}

// A host key file that cannot be used does not keep the owner out.
func TestRescueSSHBadHostKey(t *testing.T) {
	owner := rescueKey(t)
	dir := t.TempDir()
	r := &RescueSSH{Listen: "127.0.0.1:0", HostKey: filepath.Join(dir, "missing-dir", "k.pem"), Logf: func(string, ...any) {},
		Site: SiteOptions{Shell: "/bin/sh", Home: dir}}
	r.SetKeys([]ssh.PublicKey{owner.PublicKey()})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := rescueDial(r.Addr(), "root", ssh.PublicKeys(owner))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// authorized_keys lines: plain keys only; options, junk and two keys on a
// line are skipped (never obeyed half), comments and blanks ignored, a
// duplicate taken once.
func TestParseRescueKeys(t *testing.T) {
	a, b := rescueKey(t), rescueKey(t)
	la := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(a.PublicKey())))
	lb := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(b.PublicKey())))
	text := strings.Join([]string{
		"# the owner",
		"",
		la + " owner@laptop",
		`from="10.0.0.1" ` + lb,
		"not a key",
		la,
		"\t" + lb + "\r",
	}, "\n")
	keys, skipped := ParseRescueKeys([]byte(text))
	if len(keys) != 2 || keyCred(keys[0]) != keyCred(a.PublicKey()) || keyCred(keys[1]) != keyCred(b.PublicKey()) {
		t.Errorf("keys %d", len(keys))
	}
	if len(skipped) != 2 || !strings.HasPrefix(skipped[0], "line 4: has options") || !strings.HasPrefix(skipped[1], "line 5: not a public key") {
		t.Errorf("skipped %q", skipped)
	}
	if k, s := ParseRescueKeys(nil); len(k) != 0 || len(s) != 0 {
		t.Errorf("empty: %v %v", k, s)
	}
}
